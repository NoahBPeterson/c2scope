//! The text listings: the original's `VA mnemonic operands` lines (tools/tsweep.py's orig_instrs) and our /FAsc
//! listing (listing_instrs, listing_offsets). crates/neartriage reads COFF objects and PE images into the same type.
use crate::coff::{self, Object};
use crate::decode::disasm;
use crate::jumptables as jt;
use crate::score;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// (mnemonic, operands, immediate relocated, displacement relocated)
pub type Dec = (String, String, bool, bool);
pub type Range = (i64, i64, HashSet<i64>);

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
#[serde(default)]
pub struct Listing {
    /// (mnemonic, operands) as the listing prints them
    pub rows: Vec<(String, String)>,
    /// capstone's text of each instruction and which fields hold a relocation
    pub decoded: Option<Vec<Dec>>,
    pub addrs: Option<Vec<i64>>,
    pub va0: Option<i64>,
    /// the relocation flags come from the object: a field without one is a constant
    pub relocs: bool,
    /// our /FAsc listing (MASM operand order)
    pub listing: bool,
    pub jt: BTreeMap<i64, i64>,
    pub bt: BTreeMap<i64, i64>,
    /// {index: address of the table the instruction reads}
    pub tabref: BTreeMap<usize, i64>,
    /// local label -> address (our listing)
    pub labels: BTreeMap<String, i64>,
    pub cold: Option<usize>,
    pub dropped: Option<String>,
    pub notes: Vec<String>,
    /// (address, immediate's symbol, displacement's symbol)
    pub symat: Option<Vec<(i64, Option<String>, Option<String>)>>,
    pub walked: bool,
    pub frame_reg: Option<String>,
}

impl Listing {
    /// decoded, else the rows without relocations.
    pub fn dec(&self) -> Vec<Dec> {
        match &self.decoded {
            Some(d) => d.clone(),
            None => self.rows.iter().map(|r| (r.0.clone(), r.1.clone(), false, false)).collect(),
        }
    }
    fn with<T>(&self, f: impl FnOnce(&score::Listing) -> T) -> T {
        let dec = self.dec();
        f(&score::Listing { dec: &dec, addrs: self.addrs.as_deref(), relocs: self.relocs, symat: self.symat.as_deref() })
    }
    pub fn address_range(&self, x64: bool, va0: Option<i64>) -> Range {
        self.with(|s| score::range_of(x64, s, va0))
    }
    pub fn bside(&self, x64: bool, va0: Option<i64>, rng: Option<&Range>) -> (Vec<Vec<String>>, BTreeMap<i64, usize>, HashMap<usize, i64>) {
        let own;
        let rng = match rng {
            Some(r) => r,
            None => {
                let mut bare = self.clone();
                bare.relocs = false;
                own = bare.address_range(x64, va0.or(self.va0));
                &own
            }
        };
        self.with(|s| score::keys_of(x64, s, rng.0, rng.1, &rng.2))
    }

    /// (mnemonic, operands) as capstone writes them (tsweep.cs_text).
    pub fn cs_text(&self) -> Vec<(String, String)> {
        if !self.listing {
            return self.rows.clone();
        }
        self.rows.iter().enumerate().map(|(k, x)| match self.decoded.as_ref().and_then(|d| d.get(k)) {
            None => canon_listing(&x.0, &x.1),
            Some(d) if d.0 == "npad" || d.0 == "db" => x.clone(),
            Some(d) => {
                let t = format!("{} {}", d.0, d.1);
                let (a, b) = t.split_once(char::is_whitespace).unwrap_or((t.as_str(), ""));
                (a.to_string(), b.trim().to_string())
            }
        }).collect()
    }
}

pub fn canon_listing(mn: &str, ops: &str) -> (String, String) {
    if matches!(mn.to_lowercase().as_str(), "test" | "xchg") {
        let o: Vec<String> = split_ops(ops).iter().map(|x| x.trim().to_string()).collect();
        let reg = |t: &str| rx!(r"(?i)\A(?:r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])[dwb]?|[sd]il|[sb]pl|e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p)\z").is_match(t);
        if o.len() == 2 && reg(&o[0]) && (reg(&o[1]) || rx!(r"(?i)\[|\bPTR\b").is_match(&o[1])) {
            return (mn.to_string(), format!("{}, {}", o[1], o[0]));
        }
    }
    let m = match mn.to_lowercase().as_str() {
        "fcomip" => "fcompi".to_string(),
        "fucomip" => "fucompi".to_string(),
        _ => mn.to_string(),
    };
    (m, ops.to_string())
}

pub fn split_ops(ops: &str) -> Vec<String> {
    let (mut out, mut depth, mut cur) = (vec![], 0i32, String::new());
    for ch in ops.chars() {
        if ch == ',' && depth == 0 {
            out.push(std::mem::take(&mut cur));
            continue;
        }
        depth += (ch == '[') as i32;
        depth -= (ch == ']') as i32;
        cur.push(ch);
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// An alignment pad as tsweep._key names one.
fn is_pad(mn: &str, ops: &str) -> bool {
    if mn == "npad" || mn == "nop" || mn == "mov" && ops.replace(' ', "") == "edi,edi" {
        return true;
    }
    mn == "lea" && rx!(r"\A\s*(\w+)\s*,\s*(?:dword ptr\s*)?\[\s*(\w+)\s*(?:\+\s*0x0*0?\s*|\+\s*0\s*)?\]\s*\z")
        .captures(&ops.to_lowercase()).is_some_and(|c| c[1] == c[2])
}

fn strip_rows<'a>(addrs: &[i64], rows: &'a [(String, String)]) -> Vec<jt::Row<'a>> {
    addrs.iter().zip(rows).map(|(v, r)| (Some(*v), r.0.as_str(), r.1.as_str())).collect()
}

fn hexva(t: &str) -> Option<i64> {
    let t = t.trim().to_lowercase();
    let b = t.strip_prefix("0x").unwrap_or(&t);
    if b.is_empty() || !b.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(b, 16).ok().map(|v| v as i64)
}

/// Lines `VA mnemonic operands` (capstone-style disassembly of the original function).
pub fn orig_text(text: &str, x64: bool) -> Result<Listing, String> {
    let mut out: Vec<(String, String)> = vec![];
    let mut va: Vec<String> = vec![];
    let (mut offs, mut separated) = (false, false);
    let mut l = Listing::default();
    for (n, raw) in text.lines().enumerate() {
        if raw.starts_with("#table ") || raw.starts_with("#btable ") {
            separated = true;
            let w: Vec<&str> = raw.split_whitespace().collect();
            let bad = || format!("line {}: a bad {} line", n + 1, w.first().copied().unwrap_or("#table"));
            let base = w.get(1).and_then(|x| hexva(x)).ok_or_else(bad)?;
            for (k, x) in w.iter().skip(2).enumerate() {
                if w[0] == "#table" {
                    l.jt.insert(base + 4 * k as i64, hexva(x).ok_or_else(bad)?);
                } else {
                    l.bt.insert(base + k as i64, x.parse().map_err(|_| bad())?);
                }
            }
            continue;
        }
        let mut ln = raw.to_string();
        if ln.contains(';') && !ln.starts_with('#') {
            // a trailing ` ; comment` (a value, a note) is no operand text; `; -> SYMBOL` stays
            let s = ln.trim_end().to_string();
            ln = match rx!(r"\s+;").find_iter(&s).find(|m| !s[m.end()..].starts_with(" -> ")) {
                Some(m) => s[..m.start()].to_string(),
                None => s,
            };
        }
        let mut it = ln.trim_start().splitn(2, char::is_whitespace);
        let Some(p0) = it.next().filter(|x| !x.is_empty()) else { continue };
        let rest = it.next().unwrap_or("").trim_start();
        let (p1, p2) = match rest.split_once(char::is_whitespace) {
            Some((a, b)) => (a, b.trim()),
            None => (rest, ""),
        };
        let mut p0 = p0.to_string();
        let mut p2 = p2.to_string();
        if !p1.is_empty() && p0.starts_with("+0x") {
            p0 = p0[1..].to_string();
            offs = true;
            if p1.starts_with('j') || p1.starts_with("loop") {
                // `+0xOFF` jump targets (not after a word character or `]`)
                let mut s = String::new();
                let mut last = 0;
                for m in rx!(r"\+(0x[0-9a-f]+)\b").captures_iter(&p2) {
                    let whole = m.get(0).map_or(0..0, |x| x.range());
                    let prev = p2[..whole.start].chars().next_back();
                    if prev.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == ']') {
                        continue;
                    }
                    s.push_str(&p2[last..whole.start]);
                    s.push_str(&m[1]);
                    last = whole.end;
                }
                s.push_str(&p2[last..]);
                p2 = s;
            }
        } else if !p1.is_empty() && !rx!(r"\A(?:0x)?[0-9a-fA-F]+:?\z").is_match(&p0) {
            continue; // a header line
        }
        if !p1.is_empty() {
            out.push((p1.to_string(), p2.trim().to_string()));
            va.push(p0.to_lowercase().trim_end_matches(':').to_string());
        }
    }
    // a long alignment pad is `jmp` over the padding: one npad
    let vn: Vec<Option<i64>> = va.iter().map(|v| hexva(v)).collect();
    for i in 0..out.len().saturating_sub(2) {
        if out[i].0 != "jmp" || !is_pad(&out[i + 1].0, &out[i + 1].1) {
            continue;
        }
        let x = hexva(&out[i].1);
        let mut k = i + 1;
        while k < out.len() && vn[k] != x && (is_pad(&out[k].0, &out[k].1)
            || out[k].0 == "jmp" && matches!((hexva(&out[k].1), vn[k], x), (Some(t), Some(v), Some(x)) if v < t && t <= x))
        {
            k += 1;
        }
        if x.is_some() && k < out.len() && vn[k] == x {
            for r in out.iter_mut().take(k).skip(i) {
                if r.0 == "jmp" {
                    *r = ("npad".into(), String::new());
                }
            }
        }
    }
    // a WinLicense / Themida SDK region marker (`jmp short` over "WL  ", data)
    for i in 0..out.len().saturating_sub(2) {
        let x = if out[i].0 == "jmp" { hexva(&out[i].1) } else { None };
        let (Some(x), Some(v)) = (x, vn[i]) else { continue };
        if !matches!(x - v, 0x12 | 0x17) || out[i + 1] != ("push".into(), "edi".into()) || out[i + 2] != ("dec".into(), "esp".into()) {
            continue;
        }
        if let Some(k) = (i + 1..out.len().min(i + 24)).find(|q| vn[*q].is_some_and(|v| v >= x)) {
            if vn[k] == Some(x) {
                for r in out.iter_mut().take(k).skip(i) {
                    *r = ("db".into(), String::new());
                }
            }
        }
    }
    let mut dec: Vec<Dec> = out.iter().map(|r| (r.0.clone(), r.1.clone(), false, false)).collect();
    if x64 {
        // a TLS variable: the immediate after `mov rax, gs:[0x58]` is a relocation
        for (i, (mn, ops)) in out.iter().enumerate() {
            if mn == "mov" && rx!(r"\A\w+, (?:0x[0-9a-f]+|\d+)\z").is_match(ops) && out[i.saturating_sub(4)..i].iter().any(|r| r.1.contains("gs:[0x58]")) {
                dec[i].2 = true;
            }
        }
    }
    l.rows = out;
    l.decoded = Some(dec);
    let vas: Option<Vec<i64>> = va.iter().map(|v| hexva(v)).collect();
    let Some(vas) = vas else { return Ok(l) };
    l.va0 = vas.first().copied();
    l.addrs = Some(vas.clone());
    // jump tables inside the range decode as garbage: their rows are left out
    if !offs && !separated && l.rows.iter().any(|r| r.0 == "jmp" && (x64 || r.1.contains("*4"))) {
        let rows = strip_rows(&vas, &l.rows);
        let s = jt::strip(&rows, &jt::ranges(&jt::uses(&rows, x64, &HashMap::new())), &[], None);
        let n = rows.len();
        drop(rows);
        if s.keep.len() < n {
            l.rows = s.keep.iter().map(|k| l.rows[*k].clone()).collect();
            l.decoded = l.decoded.map(|d| s.keep.iter().map(|k| d[*k].clone()).collect());
            l.addrs = Some(s.keep.iter().map(|k| vas[*k]).collect());
        }
        l.dropped = s.note();
    }
    Ok(l)
}

/// neartriage.read_s: without the comments another tool appended to the lines.
pub fn read_s(path: &str, x64: bool) -> Result<Listing, String> {
    let text = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let text = String::from_utf8_lossy(&text);
    let clean: Vec<String> = text.lines().map(|ln| {
        match rx!(r"[ \t]+;").find_iter(ln).find(|m| !rx!(r"\A[ \t]*->").is_match(&ln[m.end()..])) {
            Some(m) => ln[..m.start()].to_string(),
            None => ln.to_string(),
        }
    }).collect();
    orig_text(&clean.join("\n"), x64).map_err(|e| format!("{}: {}", path, e))
}

/// A linear disassembly whose jump tables could not be taken out by address: cut by position.
pub fn cut_tables(x64: bool, l: &mut Listing) {
    let Some(addrs) = l.addrs.clone() else { return };
    if x64 || addrs.is_empty() || addrs.len() != l.rows.len() || l.listing || l.relocs || !l.jt.is_empty() || l.dropped.is_some() {
        return;
    }
    let rows = strip_rows(&addrs, &l.rows);
    let (lo, hi) = (addrs[0], addrs[addrs.len() - 1]);
    let us: Vec<jt::Use> = jt::uses(&rows, false, &HashMap::new());
    if us.is_empty() {
        return;
    }
    let offs = lo < 0x1000 && us.iter().any(|u| u.jt > hi + 0x1000);
    let us: Vec<&jt::Use> = us.iter().filter(|u| offs || u.jt < 0x1000 && !(lo <= u.jt && u.jt <= hi)).collect();
    if us.is_empty() {
        return;
    }
    let last = us.iter().map(|u| u.row).max().unwrap_or(0);
    let need = 4 * us.iter().map(|u| u.n.unwrap_or(1)).max().unwrap_or(1);
    let tg: HashSet<i64> = rows.iter().filter(|r| jt::is_jump(r.1)).filter_map(|r| jt::number(r.2.trim_start_matches('+'))).collect();
    let end = addrs[addrs.len() - 1] + 1;
    let cand = (last + 1..rows.len()).filter(|&k| (addrs[k] - addrs[0]).rem_euclid(4) == 0
        && (jt::ends(rows[k - 1].1) || jt::is_fill(rows[k - 1].1, rows[k - 1].2)) && end - addrs[k] >= need && !tg.contains(&addrs[k])).last();
    let Some(mut k0) = cand else { return };
    let stop = (k0 + 1..rows.len()).find(|&k| tg.contains(&addrs[k]) && addrs[k] >= addrs[k0] + need).unwrap_or(rows.len());
    let mut keep: Vec<usize> = (0..k0).chain(stop..rows.len()).collect();
    while let Some(&t) = keep.last() {
        if !(t < k0 && jt::is_fill(rows[t].1, rows[t].2) && t + 1 == k0) {
            break;
        }
        k0 -= 1;
        keep.pop();
    }
    let n = rows.len() - keep.len();
    let note = format!("{} row(s) from {:#x} on are read as the function's jump table(s), not as instructions (placed by \
        position: the table's address in the `jmp` is not one of the listing's; `#table ADDR T1 T2 ..` lines say it exactly)", n, addrs[k0]);
    drop(rows);
    let total = l.rows.len();
    l.rows = keep.iter().map(|k| l.rows[*k].clone()).collect();
    l.addrs = Some(keep.iter().map(|k| addrs[*k]).collect());
    if l.decoded.as_ref().is_some_and(|d| d.len() == total) {
        l.decoded = l.decoded.take().map(|d| keep.iter().map(|k| d[*k].clone()).collect());
    }
    l.dropped = Some(note);
}

pub fn is_listing(path: &str) -> Result<bool, String> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let head = String::from_utf8_lossy(&b[..b.len().min(1 << 16)]);
    Ok(rx!(r"(?m)^(\S+)[ \t]+PROC\b").is_match(&head) || path.ends_with(".asm") || path.ends_with(".cod"))
}

pub fn proc_names(text: &str) -> Vec<(usize, &str)> {
    rx!(r"(?m)^(\S+)[ \t]+PROC\b").captures_iter(text).filter_map(|c| c.get(1).map(|m| (m.start(), m.as_str()))).collect()
}

/// (start, end) of the PROC .. ENDP text of the function selected by `func` (c2trace.listing_proc).
pub fn listing_proc(text: &str, func: &str) -> Result<(usize, usize), String> {
    let pat = c2core::anon_ns(&c2core::func_pat(func));
    let procs = proc_names(text);
    let endp = |at: usize| text[at..].find("ENDP").map(|e| (at, at + e)).ok_or_else(|| "a PROC without ENDP".to_string());
    if let Some(p) = procs.iter().find(|p| c2core::anon_ns(p.1) == pat) {
        return endp(p.0);
    }
    match procs.iter().find(|p| c2core::anon_ns(p.1).contains(&pat)) {
        Some(p) => endp(p.0),
        None => Err(format!("{} PROC not in the listing", func)),
    }
}

/// [(offset, "mnemonic operands")] of one function's PROC .. ENDP text, as the listing prints them.
pub fn listing_offsets(body: &str) -> Vec<(i64, String)> {
    let (mut out, mut pend): (indexmap::IndexMap<i64, String>, Option<i64>) = (Default::default(), None);
    let line = |mn: &str, ops: &str| format!("{} {}", mn, rx!(r"\s*;.*").replace_all(ops, "")).trim().to_string();
    for ln in body.lines() {
        if let Some(m) = rx!(r"\A\s+([0-9a-f]{5})\t[0-9a-f ]+(?:\t+ (\w+)\s*(.*))?\z").captures(ln) {
            let Ok(at) = i64::from_str_radix(&m[1], 16) else { continue };
            match m.get(2) {
                Some(mn) => {
                    out.insert(at, line(mn.as_str(), m.get(3).map_or("", |g| g.as_str())));
                    pend = None;
                }
                None => pend = Some(at),
            }
        } else if let (Some(at), Some(c)) = (pend, rx!(r"\A\t[0-9a-f ]+\t+ (\w+)\s*(.*)").captures(ln)) {
            out.insert(at, line(&c[1], &c[2])); // a continuation line of a long instruction
            pend = None;
        }
    }
    out.into_iter().collect()
}

/// Index of a `ret` followed by inter-function padding (int3) or a new `push ebp; mov ebp, esp` prologue: the listing
/// ran into the next function. Mid-function alignment pads are nop / lea / npad and never follow with int3.
pub fn listing_overrun(ins: &[(String, String)]) -> Option<usize> {
    (0..ins.len().saturating_sub(1)).find(|&k| {
        let next = &ins[k + 1];
        ins[k].0 == "ret"
            && (next.0 == "int3"
                || next.0 == "push" && next.1 == "ebp" && ins.get(k + 2).is_some_and(|i| i.0 == "mov" && i.1.replace(' ', "") == "ebp,esp"))
    })
}

/// What to say once about an original's listing that holds more than the function: what was left out behind a jump
/// table, or that it runs into the next function.
pub fn orig_warning(path: &str, l: &Listing) -> Option<String> {
    if let Some(d) = l.dropped.as_ref().filter(|d| !d.is_empty()) {
        return Some(format!("warning: {path}: {d}"));
    }
    let k = listing_overrun(&l.rows)?;
    let next = &l.rows[k + 1].0;
    Some(format!("warning: {path} runs past the function's end: a ret at instruction {k} is followed by {} ({} of {} instructions are another \
        function or padding; bdiff and alignment score against them). Regenerate the listing for this function's size.",
        if next == "push" { "a new prologue" } else { next }, l.rows.len() - k - 1, l.rows.len()))
}

/// (the immediate's symbol, the displacement's symbol) one listing instruction's text names.
fn field_syms(x64: bool, mn: &str, ops: &str, offset: bool) -> (Option<String>, Option<String>) {
    let mut ops = ops.to_string();
    if matches!(mn, "lock" | "rep" | "repe" | "repne" | "repz" | "repnz") {
        ops = rx!(r"\A\s*\w+\s*").replace(&ops, "").to_string();
    }
    let (mut imm, mut mem) = (None, None);
    for o in split_ops(&ops) {
        let is_mem = rx!(r"\bPTR\b|\[|^\s*[cdefgs]s:").is_match(&o);
        let o = rx!(r"\A(?:BYTE|WORD|DWORD|QWORD|TBYTE|FWORD|XMMWORD|MMWORD|OWORD)\s+PTR\s+").replace(o.trim(), "").to_string();
        let o = rx!(r"\A[cdefgs]s:").replace(&o, "").to_string();
        let o = o.strip_prefix("FLAT:").unwrap_or(&o).to_string();
        if o.contains("OFFSET") {
            if let Some(m) = rx!(r"\bOFFSET\s+(?:FLAT:)?([A-Za-z_?@$][\w?@$.]*)").captures(&o) {
                if offset {
                    imm = Some(m[1].to_string());
                }
            }
            continue;
        }
        let Some(m) = rx!(r"\A([\w?@$.]+)\s*(\[[^\]]*\])?").captures(&o) else { continue };
        let name = m[1].to_lowercase();
        let wide = x64 && rx!(r"\A(?:r[abcd]x|r[sd]i|r[sb]p|r(?:[89]|1[0-5])[dwb]?|[sd]il|[sb]pl)\z").is_match(&name);
        if wide || rx!(r"\A(?:e?[a-d]x|[a-d][lh]|e?[sd]i|e?[sb]p|st|st\(\d\)|xmm\d+|mm\d|-?[0-9][0-9a-f]*h?)\z").is_match(&name) {
            continue;
        }
        if m.get(2).is_some_and(|g| rx!(r"\A\[\s*[er][sb]p\b").is_match(g.as_str())) {
            continue; // a frame variable
        }
        if is_mem {
            mem = Some(m[1].to_string());
        } else {
            imm = Some(m[1].to_string());
        }
    }
    (imm, mem)
}

struct Raw {
    off: i64,
    code: Vec<u8>,
    mn: String,
    ops: String,
}

/// capstone's text of one listing instruction's bytes and which fields hold a relocation.
fn decode_listed(x64: bool, at: i64, d: &Raw, rel: Option<&HashSet<i64>>) -> Dec {
    if d.mn == "npad" {
        return ("npad".into(), String::new(), false, false);
    }
    let db = || ("db".to_string(), d.code.iter().map(|b| format!("{:02x}", b)).collect::<String>(), false, false);
    if d.mn.eq_ignore_ascii_case("db") {
        return db();
    }
    let Some(ins) = disasm(&d.code, at as u64, x64).filter(|i| i.len == d.code.len()) else { return db() };
    let mut imm_sym = rx!(r"\bOFFSET\b").is_match(&d.ops);
    let mut mem_sym = false;
    let mut ops = d.ops.clone();
    if matches!(d.mn.as_str(), "lock" | "rep" | "repe" | "repne" | "repz" | "repnz") {
        ops = rx!(r"\A\s*\w+\s*").replace(&ops, "").to_string();
    }
    if let Some(rel) = rel.filter(|r| !r.is_empty()) {
        imm_sym |= ins.imm.is_some_and(|f| rel.contains(&(at + f.0 as i64)));
        mem_sym |= ins.disp.is_some_and(|f| rel.contains(&(at + f.0 as i64)));
    }
    let (iname, mname) = field_syms(x64, "", &ops, false);
    mem_sym |= mname.is_some();
    imm_sym |= iname.is_some();
    (ins.mn, ins.ops, imm_sym, mem_sym)
}

fn label_ref(ops: &str) -> Option<&str> {
    rx!(r"(?:^|[\s:])(?:imagerel\s+)?(\$L[\w@?$]+)").captures(ops).and_then(|c| c.get(1)).map(|m| m.as_str())
}

fn sibling_obj(asm: &str) -> String {
    let p = std::path::Path::new(asm);
    p.with_extension("obj").to_string_lossy().into_owned()
}

/// Function-relative byte offsets covered by a relocation in the object next to the listing.
pub fn obj_relocs(asm: &str, name: &str) -> Result<Option<HashSet<i64>>, String> {
    let obj = sibling_obj(asm);
    if !std::path::Path::new(&obj).exists() {
        return Ok(None);
    }
    let o = Object::open(&obj)?;
    let Some(&(si, val)) = o.symbols.get(name) else { return Ok(None) };
    let mut out = HashSet::new();
    for r in &o.sections[si].relocs {
        for k in 0..coff::reloc_size(false, r.2) {
            out.insert(r.0 as i64 + k as i64 - val as i64);
        }
    }
    Ok(Some(out))
}

fn obj_cold_relocs(asm: &str, name: &str) -> Vec<HashSet<i64>> {
    let Ok(o) = Object::open(&sibling_obj(asm)) else { return vec![] };
    o.cold(name).0.iter().map(|&(si, lo, hi)| {
        o.sections[si].relocs.iter().filter(|r| (lo..hi).contains(&(r.0 as usize)))
            .flat_map(|r| (0..coff::reloc_size(o.x64, r.2)).map(move |k| r.0 as i64 + k as i64 - lo as i64)).collect()
    }).collect()
}

/// Our /FAsc listing's instructions of func (tsweep.listing_instrs).
pub fn listing_instrs(path: &str, func: &str, x64: bool) -> Result<Listing, String> {
    let text = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let text = String::from_utf8_lossy(&text).replace("\r\n", "\n");
    let (i, j) = listing_proc(&text, func).map_err(|e| format!("{}: {}", path, e))?;
    let body = &text[i..j];
    let mut l = Listing::default();
    let (mut dec, mut buf, mut off): (Vec<Raw>, Vec<u8>, i64) = (vec![], vec![], 0);
    let mut labels: HashMap<String, usize> = HashMap::new();
    let mut pend: Vec<String> = vec![];
    for ln in body.lines() {
        let m = rx!(r"\A(?:\s+([0-9a-f]{5}))?\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *(?:\t+ (\w+)\s*(.*))?\z").captures(ln);
        let Some(m) = m else {
            if let Some(m) = rx!(r"\A(\$[\w@?$]+):").captures(ln) {
                pend.push(m[1].to_string());
            }
            continue;
        };
        if let Some(o) = m.get(1) {
            buf.clear();
            off = i64::from_str_radix(o.as_str(), 16).map_err(|e| e.to_string())?;
        }
        buf.extend(m[2].split_whitespace().filter_map(|h| u8::from_str_radix(h, 16).ok()));
        if let Some(mn) = m.get(3) {
            let ops = rx!(r"\s*;.*").replace_all(m.get(4).map_or("", |g| g.as_str()), "").to_string();
            for x in pend.drain(..) {
                labels.insert(x, l.rows.len());
            }
            l.rows.push((mn.as_str().to_string(), ops.clone()));
            dec.push(Raw { off, code: std::mem::take(&mut buf), mn: mn.as_str().to_string(), ops });
        }
    }
    l.listing = true;
    if l.rows.is_empty() || dec.iter().any(|d| d.code.is_empty()) {
        return Ok(l);
    }
    let name = body.split_whitespace().next().unwrap_or("").to_string();
    let rel = obj_relocs(path, &name)?;
    let n = dec.len();
    let mut part = vec![0i64; n]; // offsets start again: EH funclets, or a cold part
    for k in 1..n {
        part[k] = part[k - 1] + (dec[k].off < dec[k - 1].off) as i64;
    }
    let refs: Vec<Option<String>> = dec.iter().map(|d| label_ref(&d.ops).map(str::to_string)).collect();
    let target: Vec<Option<usize>> = refs.iter().map(|r| r.as_ref().and_then(|r| labels.get(r).copied())).collect();
    // the restarted parts the function's own code jumps to: its cold code
    let mut cold: Vec<i64> = vec![];
    if part[n - 1] != 0 {
        let mut found: BTreeSet<i64> = BTreeSet::from([0]);
        let mut grew = true;
        while grew {
            grew = false;
            for (k, t) in target.iter().enumerate() {
                if let Some(t) = t {
                    let mn = dec[k].mn.to_lowercase();
                    if found.contains(&part[k]) && !found.contains(&part[*t]) && (mn == "dd" || jt::is_jump(&mn)) {
                        found.insert(part[*t]);
                        grew = true;
                    }
                }
            }
        }
        cold = found.into_iter().filter(|p| *p != 0).collect();
    }
    let mut base: BTreeMap<i64, i64> = BTreeMap::from([(0, 0)]);
    let mut end = dec.iter().enumerate().filter(|(k, _)| part[*k] == 0).map(|(_, d)| d.off + d.code.len() as i64).max().unwrap_or(0);
    let crel = if !cold.is_empty() && rel.is_some() { obj_cold_relocs(path, &name) } else { vec![] };
    for &p in &cold {
        let b = (end + 15) & !15;
        base.insert(p, b);
        end = b + dec.iter().enumerate().filter(|(k, _)| part[*k] == p).map(|(_, d)| d.off + d.code.len() as i64).max().unwrap_or(0);
    }
    let rels: BTreeMap<i64, Option<HashSet<i64>>> = base.iter().map(|(&p, &b)| {
        let r = if p == 0 {
            rel.clone()
        } else {
            cold.iter().position(|c| *c == p).and_then(|q| crel.get(q)).map(|c| c.iter().map(|o| o + b).collect())
        };
        (p, r)
    }).collect();
    let at = |k: usize| dec[k].off + base.get(&part[k]).copied().unwrap_or(0);
    let mut decoded: Vec<Dec> = (0..n).map(|k| decode_listed(x64, at(k), &dec[k], rels.get(&part[k]).and_then(|r| r.as_ref()))).collect();
    let addrs: Vec<i64> = (0..n).map(at).collect();
    l.labels = labels.iter().map(|(x, k)| (x.clone(), addrs.get(*k).copied().unwrap_or(0))).collect();
    l.cold = part.iter().position(|p| cold.contains(p));
    for k in 0..n {
        let Some(t) = target[k] else { continue };
        let mn = dec[k].mn.to_lowercase();
        if mn == "dd" {
            l.jt.insert(addrs[k], addrs[t]);
        } else if jt::is_jump(&mn) && !dec[k].ops.contains('[') {
            if part[k] != part[t] {
                decoded[k].1 = format!("{:#x}", addrs[t]); // relocated: the bytes hold 0
            }
        } else if dec[k].ops.contains('[') {
            l.tabref.insert(k, addrs[t]);
        }
    }
    for k in 0..n {
        if dec[k].mn.to_lowercase() == "db" {
            for (q, b) in dec[k].code.iter().enumerate() {
                l.bt.insert(addrs[k] + q as i64, *b as i64);
            }
        }
    }
    l.relocs = rel.is_some();
    if !x64 {
        let mut sym = vec![];
        for k in 0..n {
            if decoded[k].0 != "npad" && decoded[k].0 != "db" {
                let s = field_syms(x64, &dec[k].mn, &dec[k].ops, true);
                if s.0.is_some() || s.1.is_some() {
                    sym.push((addrs[k], s.0, s.1));
                }
            }
        }
        l.symat = Some(sym);
    }
    l.decoded = Some(decoded);
    l.addrs = Some(addrs);
    Ok(l)
}

/// The function named after the original's address: FUN_<va> first.
pub fn named_after(names: &[String], va: i64) -> Option<String> {
    let (a, b) = (format!("{:08x}", va), format!("{:x}", va));
    let hit: Vec<&String> = names.iter().filter(|n| n.to_lowercase().contains(&a) || n.to_lowercase().contains(&b)).collect();
    let fun = regex::Regex::new(&format!(r"(?i)FUN_0*{:x}", va)).ok()?;
    hit.iter()
        .find(|n| fun.find_iter(n).any(|m| !n[m.end()..].starts_with(|c: char| c.is_ascii_hexdigit())))
        .or(hit.first())
        .map(|s| s.to_string())
}

/// The PROC to read: --func, else the one named after the original's address, else the largest.
pub fn pick_func(path: &str, func: Option<&str>, va: Option<i64>) -> Result<String, String> {
    if let Some(f) = func.filter(|f| !f.is_empty()) {
        return Ok(f.to_string());
    }
    let b = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let text = String::from_utf8_lossy(&b).replace("\r\n", "\n");
    let names: Vec<String> = proc_names(&text).into_iter().map(|p| p.1.to_string())
        .filter(|n| !rx!(r"\$\d*$|^__ehhandler|^__unwindfunclet").is_match(n)).collect();
    if let Some(va) = va.filter(|v| *v != 0) {
        if let Some(h) = named_after(&names, va) {
            return Ok(h);
        }
    }
    let (mut best, mut size) = (None, -1i64);
    for n in names {
        let i = text.find(&format!("{} ", n)).or_else(|| text.find(&n)).unwrap_or(0);
        let e = text[i..].find("ENDP").map_or(-1, |e| (i + e) as i64);
        if e - i as i64 > size {
            size = e - i as i64;
            best = Some(n);
        }
    }
    best.ok_or_else(|| format!("{}: the listing has no function", path))
}
