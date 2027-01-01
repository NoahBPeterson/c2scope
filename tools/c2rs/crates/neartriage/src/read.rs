//! A COFF object's function (neartriage.read_obj, obj_listing), a PE image's (c2judge.orig_listing), and the readers'
//! front door (read_orig, read_draft).
use crate::coff::{self, Object};
use crate::decode::disasm;
use crate::ins::rx;
use crate::jumptables as jt;
use crate::listing::{self, Listing};
use std::collections::{BTreeMap, BTreeSet, HashMap};

fn base_name(p: &str) -> String {
    std::path::Path::new(p).file_name().map_or(String::new(), |n| n.to_string_lossy().into_owned())
}

/// The nearest-size rule for a draft object when no function was asked for and none is named after the original.
pub struct Want<'a> {
    pub func: Option<&'a str>,
    pub va: Option<i64>,
    pub osize: Option<i64>,
    pub strict: bool,
}

fn pick(x64: bool, path: &str, ob: &Object, w: &Want) -> Result<(String, Option<String>), String> {
    if ob.x64 != x64 {
        let a = if ob.x64 { "x64" } else { "x86" };
        return Err(format!("neartriage: {} is an {} object: pass --c2 of an {} build", path, a, a));
    }
    let names: Vec<String> = ob.functions.iter().map(|f| f.name.clone()).collect();
    if let Some(func) = w.func.filter(|f| !f.is_empty()) {
        let pat = c2core::anon_ns(&c2core::func_pat(func));
        let name = names.iter().find(|n| c2core::anon_ns(n) == pat).or_else(|| names.iter().find(|n| c2core::anon_ns(n).contains(&pat)));
        return name.map(|n| (n.clone(), None)).ok_or_else(|| {
            let have = names.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
            format!("neartriage: no function {} in {} (it has: {})", func, path, if have.is_empty() { "none".into() } else { have })
        });
    }
    if names.is_empty() {
        return Err(format!("neartriage: {} defines no function", path));
    }
    if let Some(n) = w.va.filter(|v| *v != 0).and_then(|va| listing::named_after(&names, va)) {
        return Ok((n, None));
    }
    let largest = || {
        let mut best = &ob.functions[0];
        for f in &ob.functions {
            if f.size > best.size {
                best = f;
            }
        }
        best.name.clone()
    };
    if !(w.strict && names.len() > 1) {
        return Ok((largest(), None));
    }
    let osize = w.osize.filter(|s| *s != 0);
    let mut by = ob.functions.clone();
    by.sort_by_key(|f| (osize.map_or(-(f.size as i64), |o| (f.size as i64 - o).abs()), f.name.clone()));
    if let Some(o) = osize {
        let (d0, d1) = ((by[0].size as i64 - o).abs(), (by[1].size as i64 - o).abs());
        if d0 as f64 <= 0.15 * o as f64 && d1 >= 3 * d0 + 16 {
            let note = format!("draft function {} ({} bytes) picked from the {} functions of {}: the nearest to the original's size \
                (about {} bytes; the next nearest, {}, has {}). --func NAME picks another", by[0].name, by[0].size, names.len(),
                base_name(path), o, by[1].name, by[1].size);
            return Ok((by[0].name.clone(), Some(note)));
        }
    }
    let list: Vec<String> = by.iter().take(20).map(|f| format!("  {:6} bytes  {}", f.size, f.name)).collect();
    let more = if by.len() > 20 { format!("\n  .. ({} more)", by.len() - 20) } else { String::new() };
    Err(format!("neartriage: {} defines {} functions and none is clearly the original's ({}): give --func NAME. Nearest in size first:\n{}{}",
        path, names.len(), osize.map_or("its size is not known".to_string(), |o| format!("about {} bytes", o)), list.join("\n"), more))
}

/// One function of a COFF object, its bytes decoded, the relocated fields known. A split function's cold part follows.
pub fn read_obj(x64: bool, path: &str, w: &Want) -> Result<(Listing, String), String> {
    let ob = Object::open(path)?;
    let (name, picked) = pick(x64, path, &ob, w)?;
    let f = ob.functions.iter().find(|f| f.name == name).ok_or("no such function")?.clone();
    let (cold, warn) = ob.cold(&name);
    let mut parts = vec![(f.sec, f.off, f.off + f.size, 0i64)]; // (section, start, end, our address of its start)
    let mut base = (f.size as i64 + 15) & !15;
    for (cs, lo, hi) in cold {
        parts.push((cs, lo, hi, base));
        base = (base + (hi - lo) as i64 + 15) & !15;
    }
    let ours = |ts: Option<usize>, to: i64| -> Option<i64> {
        let ts = ts?;
        parts.iter().find(|p| p.0 == ts && p.1 as i64 <= to && to < p.2 as i64).map(|p| p.3 + to - p.1 as i64)
    };
    let mut rel: HashMap<i64, Option<i64>> = HashMap::new(); // our address of each relocated field -> its target's
    let mut word: BTreeSet<i64> = BTreeSet::new();
    let mut relname: HashMap<i64, String> = HashMap::new();
    for &(s, lo, hi, b) in &parts {
        for r in &ob.sections[s].relocs {
            let o = r.0 as usize;
            if lo <= o && o < hi {
                let at = b + (o - lo) as i64;
                let t = ob.target(s, *r);
                rel.insert(at, ours(t.0, t.1));
                relname.insert(at, ob.name_of(r.1).to_string());
                if r.2 == if x64 { 3 } else { 6 } {
                    word.insert(at); // ADDR32NB / DIR32: what a table entry has
                }
            }
        }
    }
    let mut l = Listing { addrs: Some(vec![]), relocs: true, ..Listing::default() };
    let mut decoded = vec![];
    let mut addrs: Vec<i64> = vec![];
    let mut symat = vec![];
    l.notes = warn.iter().map(|w| format!("{}: warning: {}", base_name(path), w)).collect();
    if w.func.is_none_or(str::is_empty) {
        if let Some(p) = picked {
            l.notes.insert(0, p);
        }
    }
    let (mut heads, mut bytetabs): (BTreeSet<i64>, BTreeSet<i64>) = Default::default();
    for &(s, lo, hi, b) in &parts {
        let data = &ob.sections[s].data;
        let code = &data[lo.min(data.len())..hi.min(data.len())];
        let (mut at, end) = (b, b + (hi - lo) as i64);
        let end = end.min(b + code.len() as i64);
        if b != 0 && l.cold.is_none() {
            l.cold = Some(decoded.len());
        }
        while at < end {
            let i = (at - b) as usize;
            let raw = &code[i..code.len().min(i + 16)];
            if word.contains(&at) || bytetabs.contains(&at) && !heads.contains(&at) {
                // a table: entries, then a byte index table up to the next place the code jumps to, or to the end
                while word.contains(&at) {
                    if let Some(Some(t)) = rel.get(&at) {
                        l.jt.insert(at, *t);
                        heads.insert(*t);
                    }
                    at += 4;
                }
                let nxt = heads.iter().chain(word.iter()).copied().filter(|t| at <= *t && *t < end).min().unwrap_or(end);
                for q in at..nxt {
                    if let Some(c) = code.get((q - b) as usize) {
                        l.bt.insert(q, *c as i64);
                    }
                }
                at = nxt;
                continue;
            }
            let x = disasm(raw, at as u64, x64);
            if raw.first() == Some(&0xeb) && raw.get(2..6) == Some(&b"WL  "[..]) && at + 2 + (raw[1] as i64) < end {
                let n = 2 + raw[1] as usize; // an SDK region marker (`jmp` over "WL  " data)
                decoded.push(("db".to_string(), code[i..i + n].iter().map(|c| format!("{:02x}", c)).collect(), false, false));
                addrs.push(at);
                at += n as i64;
                continue;
            }
            let Some(x) = x else {
                decoded.push(("db".to_string(), format!("{:02x}", raw[0]), false, false));
                addrs.push(at);
                at += 1;
                continue;
            };
            let mut ops = x.ops.clone();
            let (mut imm, mut mem) = (false, false);
            if let Some(d) = x.disp.filter(|d| rel.contains_key(&(at + d.0 as i64))) {
                mem = true;
                if let Some(t) = rel[&(at + d.0 as i64)].filter(|t| *t >= at) {
                    l.tabref.insert(decoded.len(), t);
                    if !ops.contains("*4") || !word.iter().any(|w| *w >= t) {
                        bytetabs.insert(t);
                    }
                }
            }
            let jump = x.mn.starts_with('j') || x.mn.starts_with("loop");
            if let Some(f) = x.imm.filter(|f| rel.contains_key(&(at + f.0 as i64))) {
                imm = true;
                if jump {
                    // into another part, or a tail jump: outside, not the next instruction
                    ops = match rel[&(at + f.0 as i64)] {
                        None => "0xffffff0".to_string(),
                        Some(t) => format!("{:#x}", t),
                    };
                }
            }
            if jump && ops.starts_with("0x") {
                if let Ok(t) = i64::from_str_radix(&ops[2..], 16) {
                    heads.insert(t);
                }
            }
            if !x64 && (imm || mem) {
                let get = |on: bool, f: Option<(usize, usize)>| {
                    f.filter(|_| on).and_then(|f| relname.get(&(at + f.0 as i64))).filter(|w| !w.is_empty() && !w.starts_with('.')).cloned()
                };
                let n = (get(imm && !jump && x.mn != "call", x.imm), get(mem, x.disp));
                if n.0.is_some() || n.1.is_some() {
                    symat.push((at, n.0, n.1));
                }
            }
            decoded.push((x.mn.clone(), ops, imm, mem));
            addrs.push(at);
            at += x.len as i64;
        }
    }
    while decoded.last().is_some_and(|d| d.0 == "int3" || d.0 == "nop") {
        decoded.pop();
        addrs.pop();
    }
    // a long pad is a `jmp` over the padding: one pad
    let pad = |d: &listing::Dec| {
        d.0 == "npad" || d.0 == "nop" || d.0 == "mov" && d.1 == "edi, edi"
            || d.0 == "lea" && rx!(r"\A(\w+), (?:dword ptr )?\[(\w+)(?: \+ 0)?\]\z").captures(&d.1).is_some_and(|c| c[1] == c[2])
    };
    for i in 0..decoded.len().saturating_sub(1) {
        let x = if decoded[i].0 == "jmp" && decoded[i].1.starts_with("0x") { jt::number(&decoded[i].1).unwrap_or(0) } else { 0 };
        let mut k = i + 1;
        while k < decoded.len() && addrs[k] < x && (pad(&decoded[k]) || decoded[k].0 == "jmp") {
            k += 1;
        }
        if k > i + 1 && pad(&decoded[i + 1]) && k < decoded.len() && addrs[k] == x {
            for d in decoded.iter_mut().take(k).skip(i) {
                *d = ("npad".to_string(), String::new(), false, false);
            }
        }
    }
    l.rows = decoded.iter().map(|d| (d.0.clone(), d.1.clone())).collect();
    l.decoded = Some(decoded);
    l.addrs = Some(addrs);
    l.symat = (!x64).then_some(symat);
    Ok((l, name))
}

/// (lines, symbol): one function of a COFF object in the orig.s form, with the symbol its relocation names in place of
/// each relocated field.
pub fn obj_listing(x64: bool, path: &str, func: Option<&str>) -> Result<(Vec<String>, String), String> {
    let (lst, name) = read_obj(x64, path, &Want { func, va: None, osize: None, strict: false })?;
    let ob = Object::open(path)?;
    let f = ob.functions.iter().find(|f| f.name == name).ok_or("no such function")?;
    let data = &ob.sections[f.sec].data;
    let rel: HashMap<usize, u32> = ob.sections[f.sec].relocs.iter()
        .filter(|r| f.off <= r.0 as usize && (r.0 as usize) < f.off + f.size).map(|r| (r.0 as usize - f.off, r.1)).collect();
    let signed = |at: usize, n: usize| -> i64 {
        let s = data.get(at..(at + n).min(data.len())).unwrap_or(&[]);
        let v = s.iter().rev().fold(0u64, |a, c| a << 8 | *c as u64) as i64;
        if s.is_empty() || s.len() >= 8 {
            v
        } else {
            let sh = 64 - 8 * s.len() as u32;
            (v << sh) >> sh
        }
    };
    // ops with the number v (the field's addend) replaced by the symbol, plus the addend when it is not 0
    let put = |ops: &str, v: i64, sym: &str, rip: bool| -> String {
        let text = if v == 0 || rip { sym.to_string() } else { format!("{}{}{:#x}", sym, if v > 0 { "+" } else { "-" }, v.unsigned_abs()) };
        let spell = |v: i64| if v < 0 { format!("-{:#x}", v.unsigned_abs()) } else { format!("{:#x}", v) };
        for t in [if v.unsigned_abs() > 9 { spell(v) } else { v.to_string() }, format!("{:#x}", v & 0xffff_ffff), v.to_string()] {
            let t = t.trim_start_matches('-');
            let word = |c: char| c.is_alphanumeric() || c == '_';
            let found = ops.match_indices(t).find_map(|(at, _)| {
                if ops[at + t.len()..].starts_with(word) {
                    return None;
                }
                let start = if ops[..at].ends_with('-') { at - 1 } else { at };
                let before = ops[..start].chars().next_back();
                (!before.is_some_and(|c| word(c) || "$@?".contains(c))).then_some((start, at + t.len()))
            });
            if let Some((start, end)) = found {
                let mut pre = ops[..start].trim_end().to_string();
                let neg = ops[start..].starts_with('-') || pre.ends_with('-');
                if neg && pre.ends_with('-') {
                    pre = format!("{} +", pre[..pre.len() - 1].trim_end());
                }
                return format!("{} {}{}", pre, text, &ops[end..]).replace("[ ", "[").replace("  ", " ");
            }
        }
        if ops.trim_end().ends_with(']') {
            let o = ops.trim_end();
            return format!("{} + {}]", &o[..o.len() - 1], text);
        }
        format!("{} {{{}}}", ops, text)
    };
    let mut lines = vec![];
    let stop = lst.jt.keys().chain(lst.bt.keys()).filter(|t| **t < f.size as i64).min().map_or(f.size, |t| *t as usize);
    let mut at = 0;
    while at < stop {
        let from = f.off + at;
        let raw = data.get(from..(from + 16).min(data.len())).unwrap_or(&[]);
        let Some(x) = disasm(raw, at as u64, x64) else {
            lines.push(format!("{:08x} db 0x{:02x}", at, raw.first().copied().unwrap_or(0)));
            at += 1;
            continue;
        };
        let mut ops = x.ops.clone();
        if let Some(fl) = x.imm {
            if let Some(sym) = rel.get(&(at + fl.0)) {
                let sym = ob.name_of(*sym);
                if x.mn == "call" || x.mn.starts_with('j') || x.mn.starts_with("loop") {
                    let add = signed(f.off + at + fl.0, 4);
                    ops = if add == 0 { sym.to_string() } else { format!("{}{:+}", sym, add) };
                } else {
                    ops = put(&ops, signed(f.off + at + fl.0, fl.1), sym, false);
                }
            }
        }
        if let Some(fl) = x.disp {
            if let Some(sym) = rel.get(&(at + fl.0)) {
                let rip = ops.contains("rip");
                ops = put(&ops, signed(f.off + at + fl.0, fl.1), ob.name_of(*sym), rip);
            }
        }
        lines.push(format!("{:08x} {} {}", at, x.mn, ops).trim_end().to_string());
        at += x.len;
    }
    let pad = rx!(r"\A\S+ (?:(?:int3|nop.*)\z|lea (e\w\w), \[(e\w\w)(?: \+ 0)?\]\z|mov (e\w\w), (e\w\w)\z|lea esp, \[esp(?: \+ 0)?\]\z)");
    while lines.last().is_some_and(|l: &String| {
        pad.captures(l).is_some_and(|c| match (c.get(1), c.get(3)) {
            (Some(a), _) => c.get(2).is_some_and(|b| b.as_str() == a.as_str()),
            (_, Some(a)) => c.get(4).is_some_and(|b| b.as_str() == a.as_str()),
            _ => true,
        })
    }) {
        lines.pop();
    }
    Ok((lines, name))
}

/// A PE image as it lies in memory.
pub struct Image {
    pub base: u64,
    parts: Vec<(u64, Vec<u8>)>,
    end: u64,
}

impl Image {
    pub fn open(path: &str) -> Result<Image, String> {
        let b = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
        Image::parse(&b).map_err(|e| format!("{}: {}", path, e))
    }

    fn parse(b: &[u8]) -> Result<Image, String> {
        let get = |o: usize, n: usize| -> Result<u64, String> {
            let s = o.checked_add(n).and_then(|e| b.get(o..e)).ok_or("not a PE image (cut short)")?;
            Ok(s.iter().rev().fold(0, |a, c| a << 8 | *c as u64))
        };
        if b.get(..2) != Some(b"MZ") {
            return Err("not a PE image".into());
        }
        let pe = get(0x3c, 4)? as usize;
        if b.get(pe..pe + 4) != Some(b"PE\0\0") {
            return Err("not a PE image".into());
        }
        let (nsec, opt) = (get(pe + 6, 2)? as usize, get(pe + 20, 2)? as usize);
        let plus = get(pe + 24, 2)? == 0x20b;
        let base = if plus { get(pe + 48, 8)? } else { get(pe + 52, 4)? };
        let align = get(pe + 56, 4)?.max(1);
        let headers = get(pe + 84, 4)? as usize;
        let mut parts = vec![(0u64, b[..headers.min(b.len())].to_vec())];
        let mut end = parts[0].1.len() as u64;
        for i in 0..nsec {
            let h = pe + 24 + opt + 40 * i;
            let (vsize, va, raw, off) = (get(h + 8, 4)?, get(h + 12, 4)?, get(h + 16, 4)?, get(h + 20, 4)?);
            if vsize == 0 && raw == 0 {
                continue;
            }
            let at = va / align * align;
            if off + raw > b.len() as u64 || at >= 0x1000_0000 {
                continue;
            }
            if at < end {
                for p in &mut parts {
                    let keep = at.saturating_sub(p.0) as usize;
                    p.1.truncate(keep);
                }
            }
            let d = b[off as usize..(off + raw) as usize].to_vec();
            end = at + d.len() as u64;
            parts.push((at, d));
        }
        Ok(Image { base, parts, end })
    }

    /// The bytes at a virtual address, cut where the image ends.
    pub fn read(&self, va: i64, n: usize) -> Vec<u8> {
        let lo = (va - self.base as i64).max(0) as u64;
        let hi = (va - self.base as i64 + n as i64).max(0) as u64;
        let (lo, hi) = (lo.min(self.end), hi.min(self.end));
        let mut out = vec![0u8; (hi - lo) as usize];
        for (at, d) in &self.parts {
            let (a, b) = (lo.max(*at), hi.min(at + d.len() as u64));
            if a < b {
                out[(a - lo) as usize..(b - lo) as usize].copy_from_slice(&d[(a - at) as usize..(b - at) as usize]);
            }
        }
        out
    }
}

/// A linear disassembly that stops where no instruction is (capstone's disasm_lite).
fn sweep(data: &[u8], at: i64, x64: bool) -> Vec<(i64, String, String)> {
    let mut out = vec![];
    let mut k = 0;
    while k < data.len() {
        let Some(x) = disasm(&data[k..], (at + k as i64) as u64, x64) else { break };
        if k + x.len > data.len() {
            break;
        }
        out.push((at + k as i64, x.mn, x.ops));
        k += x.len;
    }
    out
}

struct FuncAt {
    va: i64,
    size: usize,
    cold: Vec<(i64, usize)>,
    part: bool,
}

/// The original function as `VA mnemonic operands` lines, its jump tables cut off the code and written as `#table` /
/// `#btable` lines (tools/c2judge.py orig_listing).
fn orig_listing(img: &Image, f: &FuncAt, x64: bool) -> String {
    let (lo, hi) = (f.va, f.va + f.size as i64);
    let parts = &f.cold;
    let data = img.read(lo, f.size);
    let ins = sweep(&data, lo, x64);
    let (mut tabs_jt, mut bt): (BTreeSet<i64>, BTreeSet<i64>) = Default::default();
    let hex = |t: &str| i64::from_str_radix(t, 16).unwrap_or(-1);
    for (_va, mn, op) in &ins {
        if let Some(m) = rx!(r"\[(?:e\w\w\*4 \+ )?0x([0-9a-f]+)(?: \+ e\w\w\*4)?\]").captures(op) {
            if mn == "jmp" && op.contains("*4") && (lo..hi).contains(&hex(&m[1])) {
                tabs_jt.insert(hex(&m[1]));
            }
        }
        if let Some(m) = rx!(r"byte ptr \[e\w\w \+ 0x([0-9a-f]+)\]").captures(op) {
            if mn == "movzx" && (lo - 0x1000..hi).contains(&hex(&m[1])) {
                bt.insert(hex(&m[1]));
            }
        }
    }
    let rows: Vec<jt::Row> = ins.iter().map(|x| (Some(x.0), x.1.as_str(), x.2.as_str())).collect();
    let mut us = jt::uses(&rows, x64, &HashMap::new());
    if x64 {
        us.retain(|u| u.base.is_some() && (lo..hi).contains(&u.jt));
        tabs_jt = us.iter().map(|u| u.jt).collect();
        bt = us.iter().filter_map(|u| u.bt).filter(|b| (lo..hi).contains(b)).collect();
    }
    let base = if x64 && !us.is_empty() { us[0].base.unwrap_or(0) } else { 0 };
    let biased: BTreeSet<i64> = match tabs_jt.iter().next() {
        Some(m) => bt.iter().copied().filter(|t| t < m).collect(),
        None => {
            bt.retain(|t| *t >= lo);
            BTreeSet::new()
        }
    };
    let cut = tabs_jt.iter().copied().chain(bt.difference(&biased).copied()).min().unwrap_or(hi);
    let mut out: Vec<String> = vec![];
    let cut_len = (cut - lo).clamp(0, data.len() as i64) as usize;
    for (va, mn, op) in sweep(&data[..cut_len], lo, x64) {
        out.push(format!("{:08x}  {}  {}", va, mn, op));
    }
    let mut starts: Vec<i64> = tabs_jt.iter().copied().chain(bt.difference(&biased).copied()).collect();
    starts.sort();
    starts.push(hi);
    let size: BTreeMap<i64, i64> = us.iter().filter_map(|u| {
        let (b, n) = (u.bt?, u.n.filter(|n| *n != 0)?);
        (lo <= b && b < b + u.first + n && b + u.first + n <= hi).then_some((b, u.first + n))
    }).collect();
    let mut full: HashMap<i64, i64> = HashMap::new(); // where each dword table whose size the code tells ends
    for u in &us {
        let n = if let (Some(n), None) = (u.n.filter(|n| *n != 0), u.bt) {
            u.first + n
        } else if let Some((b, s)) = u.bt.and_then(|b| size.get(&b).map(|s| (b, *s))) {
            let a = (b + u.first - lo).clamp(0, data.len() as i64) as usize;
            let z = (b + s - lo).clamp(a as i64, data.len() as i64) as usize;
            data[a..z].iter().max().map_or(0, |m| *m as i64 + 1)
        } else {
            0
        };
        let e = full.entry(u.jt).or_insert(0);
        *e = (*e).max(u.jt + 4 * n);
    }
    let mut tabs: Vec<(i64, i64)> = vec![];
    let mut entries: BTreeSet<i64> = BTreeSet::new();
    for &t in &tabs_jt {
        let end = starts.iter().position(|x| *x == t).and_then(|k| starts.get(k + 1).copied()).unwrap_or(hi);
        let mut vals: Vec<i64> = vec![];
        let mut a = t;
        while a < end.min(hi - 3) {
            let k = (a - lo).max(0) as usize;
            let word = data.get(k..k + 4).map_or(0, |w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
            let mut v = base + word as i64;
            let limit = if a < full.get(&t).copied().unwrap_or(0) { hi } else { cut };
            if !(lo <= v && v < limit) && !parts.iter().any(|(x, n)| (*x..x + *n as i64).contains(&v)) {
                if a != t {
                    break;
                }
                v = 0; // indexed from 1 itself: the entry before the table
            }
            vals.push(v);
            a += 4;
        }
        tabs.push((t, t + 4 * vals.len() as i64));
        entries.extend(vals.iter().copied());
        out.push(format!("#table {:08x} {}", t, vals.iter().map(|v| format!("{:08x}", v)).collect::<Vec<_>>().join(" ")));
    }
    let mut after: Vec<(i64, String, String)> = vec![];
    if !tabs.is_empty() && biased.is_empty() && bt.iter().all(|b| size.contains_key(b)) {
        // what lies between and behind the tables
        let mut spans: Vec<(i64, i64)> = tabs.iter().copied().chain(bt.iter().map(|t| (*t, t + size[t]))).collect();
        spans.sort();
        spans.push((hi, hi));
        let mut rows: Vec<(i64, String, String)> = ins.iter().filter(|x| x.0 < cut).cloned().collect();
        let n = rows.len();
        for w in spans.windows(2) {
            let (b, a) = (w[0].1, w[1].0);
            if a - b >= 4 {
                let x = (b - lo).clamp(0, data.len() as i64) as usize;
                let y = (a - lo).clamp(x as i64, data.len() as i64) as usize;
                rows.extend(sweep(&data[x..y], b, x64));
            }
        }
        let view: Vec<jt::Row> = rows.iter().map(|x| (Some(x.0), x.1.as_str(), x.2.as_str())).collect();
        let ent: Vec<i64> = entries.iter().copied().filter(|e| *e != 0).collect();
        after = jt::strip(&view, &[], &ent, Some(n)).keep.into_iter().filter(|k| *k >= n).map(|k| rows[k].clone()).collect();
        while after.last().is_some_and(|x| jt::is_fill(&x.1, &x.2)) {
            after.pop();
        }
        out.extend(after.iter().map(|x| format!("{:08x}  {}  {}", x.0, x.1, x.2)));
    }
    for &t in &bt {
        let mut end = if biased.contains(&t) { hi } else { starts.iter().position(|x| *x == t).and_then(|k| starts.get(k + 1).copied()).unwrap_or(hi) };
        if !after.is_empty() {
            if let Some(s) = size.get(&t) {
                end = end.min(t + s);
            }
        }
        let bytes = img.read(t, (end - t).max(0) as usize);
        out.push(format!("#btable {:08x} {}", t, bytes.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(" ")));
    }
    let mut text = out.join("\n") + "\n";
    if !f.part {
        for (k, &(va, n)) in parts.iter().enumerate() {
            let mut rest = vec![(lo, f.size)];
            rest.extend(parts.iter().enumerate().filter(|(q, _)| *q != k).map(|(_, p)| *p));
            text += &orig_listing(img, &FuncAt { va, size: n, cold: rest, part: true }, x64);
        }
    }
    text
}

/// The original from an image: --image EXE --va VA --size N [--cold ..].
pub fn read_image(x64: bool, image: &str, va: i64, size: usize, cold: &[(i64, usize)]) -> Result<Listing, String> {
    let img = Image::open(image)?;
    let text = orig_listing(&img, &FuncAt { va, size, cold: cold.to_vec(), part: false }, x64);
    listing::orig_text(&text, x64)
}

/// The original: an orig.s, or a listing's or object's function.
pub fn read_orig(x64: bool, path: &str, func: Option<&str>) -> Result<Listing, String> {
    Ok(read_draft(x64, path, &Want { func, va: None, osize: None, strict: false })?.0)
}

/// Our compile: an object, a /FAsc listing or an orig.s; (listing, the function read).
pub fn read_draft(x64: bool, path: &str, w: &Want) -> Result<(Listing, Option<String>), String> {
    if rx!(r"(?i)\.(?:c|cc|cpp|cxx|h|hpp|inl)\z").is_match(path) {
        return Err(format!("neartriage: {path} is a source file, and neartriage compiles nothing: give its .obj or /FAsc listing, or make \
one with `neartriage.py listing {path} --func F -o my.s -- FLAGS`"));
    }
    if coff::is_object(path) {
        return read_obj(x64, path, w).map(|(l, n)| (l, Some(n)));
    }
    if listing::is_listing(path)? {
        let f = listing::pick_func(path, w.func, w.va)?;
        let mut lst = listing::listing_instrs(path, &f, x64)?;
        let Some(dec) = lst.decoded.as_mut() else { return Err(format!("neartriage: {} has no code bytes (compile with /FAsc)", path)) };
        for (k, d) in dec.iter_mut().enumerate() {
            // a tail jump: relocated, its bytes read as a jump to the next instruction
            if d.0 == "jmp" && rx!(r"\A(?:0x)?[0-9a-f]+\z").is_match(&d.1)
                && rx!(r"\A[?@_A-Za-z$]").is_match(&lst.rows[k].1) && !lst.rows[k].1.starts_with("$L") && !lst.rows[k].1.starts_with("SHORT")
            {
                d.1 = "0xffffff0".into();
            }
        }
        return Ok((lst, Some(f)));
    }
    let mut lst = listing::read_s(path, x64)?;
    listing::cut_tables(x64, &mut lst);
    Ok((lst, w.func.map(str::to_string)))
}

