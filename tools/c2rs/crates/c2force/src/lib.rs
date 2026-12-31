//! c2force: the parts of tools/c2force.py that run in Rust (docs/c2/c2force.md "What runs in Rust"). Python drives
//! the compiles and hands each analysis its inputs. tests/c2force_saved.py holds its answers.
//!
//!   c2scope c2force review IN.json|-     the return-value and register-argument reviews (review.rs)
//!   c2scope c2force log LOG|-            every `# c2force` line of a trace log, as the *_log tables (log.rs)
//!   c2scope c2force frame IN.json|-      the slot, colour and colour-membership derives from a slots snapshot (frame.rs)
//!   c2scope c2force regs IN.json|-       what the derive reads off a regs report: rows of a name, the DLL's ordinals,
//!                                        a prio line's number, the holder of a register, fpreg candidates (regs.rs)
//!   c2scope c2force sched IN.json|-      the order derive's chains: what a chain waits on, the order closed over our
//!                                        DAG, the hold lines worth a trial (sched.rs)
//!   c2scope c2force flow IN.json|-       the flow derive's candidate flips from the sites c2 met (flow.rs)
//!   c2scope c2force text IN.json|-       directive lines as the DLLs read them, a --target's limits, the call
//!                                        census of two listings, a schedwant lever in words (text.rs)
//!
//! The same through `call` in process: the extension module's `c2force(cmd, text)` (crates/pyext), which
//! tools/c2force.py prefers (no process per question).

pub mod directive;
pub mod flow;
pub mod frame;
pub mod log;
pub mod regs;
pub mod report;
pub mod review;
pub mod sched;
pub mod score;
pub mod search;
pub mod text;

/// One question: `cmd` and its input text (JSON; for `log` the log itself) -> the answer as JSON text.
pub fn call(cmd: &str, text: &str) -> Result<String, String> {
    if cmd == "log" {
        return Ok(log::parse(text).to_string());
    }
    let inp: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("bad JSON: {}", e))?;
    match cmd {
        "review" => Ok(review::answer(&inp).to_string()),
        "frame" => frame::answer(&inp).map(|v| v.to_string()),
        "regs" => regs::answer(&inp).map(|v| v.to_string()),
        "sched" => sched::answer(&inp).map(|v| v.to_string()),
        "flow" => flow::answer(&inp).map(|v| v.to_string()),
        "text" => text::answer(&inp).map(|v| v.to_string()),
        "report" => report::answer(&inp).map(|v| v.to_string()),
        "score" => score::answer(&inp).map(|v| v.to_string()),
        "noops" => Ok(noops(&inp).to_string()),
        "namemap" => Ok(name_map(&inp).to_string()),
        "flowdist" => flow_dist(&inp).map(|v| v.to_string()),
        "wantsof" => wants_of(&inp).map(|v| v.to_string()),
        "readmore" => read_more(&inp).map(|v| v.to_string()),
        "spillvotes" => spill_count(&inp).map(|v| v.to_string()),
        "unwind64" => unwind64(&inp).map(|v| v.to_string()),
        "unspillvotes" => unspill_votes(&inp).map(|v| v.to_string()),
        "hookmore" => hookmore::answer(&inp).map(|v| v.to_string()),
        "branchscan" => branch_scan(&inp).map(|v| v.to_string()),
        "frameshape" => frame_shape(&inp).map(|v| v.to_string()),
        "shrinkshape" => shrink_shape(&inp).map(|v| v.to_string()),
        "hookchk64" => hookchk64(&inp).map(|v| v.to_string()),
        "hookchk" => hookchk(inp["path"].as_str().unwrap_or(""), inp["at"].as_u64().unwrap_or(0)).map(|v| v.to_string()),
        "origrows64" => orig_rows64(inp["text"].as_str().unwrap_or("")).map(|v| v.to_string()),
        "resolvepad" => Ok(resolve_pad(&inp).to_string()),
        "inlinecands" => Ok(inline_cands(&inp).to_string()),
        _ => Err(format!("unknown command {}", cmd)),
    }
}

pub fn run(argv: Vec<String>) -> i32 {
    let (Some(cmd), Some(path)) = (argv.first(), argv.get(1)) else {
        eprintln!("usage: c2scope c2force review|frame|regs|sched|flow|text|report IN.json|-\n       c2scope c2force log LOG|-");
        return 2;
    };
    let bytes = if path == "-" {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut b).unwrap_or(0);
        b
    } else {
        std::fs::read(path).unwrap_or_else(|e| c2core::die(&format!("c2scope c2force {}: {}: {}", cmd, path, e)))
    };
    match call(cmd, &String::from_utf8_lossy(&bytes)) {
        Ok(s) => {
            println!("{}", s);
            0
        }
        Err(e) => {
            eprintln!("c2scope c2force {}: {}", cmd, e);
            2
        }
    }
}

/// Python's truth of a JSON value.
pub(crate) fn flow_truthy(v: &serde_json::Value) -> bool {
    use serde_json::Value::*;
    match v {
        Null => false,
        Bool(b) => *b,
        Number(n) => n.as_f64().map_or(true, |x| x != 0.0),
        String(s) => !s.is_empty(),
        Array(a) => !a.is_empty(),
        Object(o) => !o.is_empty(),
    }
}

/// noops (c2force.py): [[kind, directive index]] of the directives that did nothing in the compile that wrote `log`:
/// a reg or slot line only `same` or `refused` (or without an event), a scratch line only refused, an order / hold
/// chain that forced no pick and held nothing. Directives are numbered in the kinds' order.
/// IN {log, kinds: [[kind, count]]}
fn noops(inp: &serde_json::Value) -> serde_json::Value {
    let t = log::parse(inp["log"].as_str().unwrap_or(""));
    let evs = |name: &str, i: u64| -> Vec<String> {
        t[name].as_array().into_iter().flatten().filter(|r| r[0].as_u64() == Some(i))
            .flat_map(|r| r[1].as_array().cloned().unwrap_or_default()).map(|e| e["what"].as_str().unwrap_or("").to_string()).collect()
    };
    let mut out = vec![];
    let mut base = 0u64;
    for kc in inp["kinds"].as_array().into_iter().flatten() {
        let (kind, n) = (kc[0].as_str().unwrap_or(""), kc[1].as_u64().unwrap_or(0));
        for i in base..base + n {
            let nop = match kind {
                "reg" => evs("force", i).iter().all(|w| w == "same" || w == "refused"),
                "slot" => evs("slot", i).iter().all(|w| w == "same" || w == "refused"),
                "scratch" => evs("scratch", i).iter().all(|w| w == "refused"),
                "order" => !evs("order", i).iter().any(|w| w == "applied" || w == "held"),
                _ => false,
            };
            if nop {
                out.push(serde_json::json!([kind, i]));
            }
        }
        base += n;
    }
    serde_json::json!(out)
}

/// inline_cands' candidates (c2force.py), best first: [[site index, plain, "yes" | "no"]]; plain: the line names the
/// callee alone (every site of it) and not the site's path.
/// IN {sites: [{inlined, costfalse, callee, depth, seq, fit: [a, b] | null}], size: {callee: n | null}, near: bool,
///     names: [callee], more: bool, less: bool, net}
fn inline_cands(inp: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    let sites: Vec<&serde_json::Value> = inp["sites"].as_array().into_iter().flatten().collect();
    let b = |v: &serde_json::Value| v.as_bool().unwrap_or(false);
    let i = |v: &serde_json::Value| v.as_i64().unwrap_or(0);
    let callee = |k: usize| sites[k]["callee"].as_str().unwrap_or("");
    let size = |k: usize| inp["size"][callee(k)].as_i64().unwrap_or(0);
    let (net, more, less) = (i(&inp["net"]), b(&inp["more"]), b(&inp["less"]));
    let names: Vec<&str> = inp["names"].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect();
    let inl: Vec<usize> = (0..sites.len()).filter(|&k| b(&sites[k]["inlined"])).collect();
    let kept: Vec<usize> = (0..sites.len()).filter(|&k| !b(&sites[k]["inlined"]) && b(&sites[k]["costfalse"])).collect();
    let mut out = vec![];
    if b(&inp["near"]) {
        let mut v = inl.clone();
        v.sort_by_key(|&k| (i(&sites[k]["fit"][0]), i(&sites[k]["fit"][1]), i(&sites[k]["depth"]), i(&sites[k]["seq"])));
        out.extend(v.into_iter().map(|k| json!([k, false, "no"])));
    }
    if !names.is_empty() {
        out.extend(kept.iter().filter(|&&k| names.contains(&callee(k))).map(|&k| json!([k, false, "yes"])));
    }
    let no = net > 0 || more;
    let from: &[usize] = if no { &inl } else if net < 0 || less { &kept } else { &[] };
    let mut plain: Vec<usize> = vec![];
    for &k in from {
        if size(k) >= 3 && !plain.iter().any(|&p| callee(p) == callee(k)) {
            plain.push(k);
        }
    }
    plain.sort_by_key(|&k| ((size(k) - net.abs()).abs(), -size(k), i(&sites[k]["seq"])));
    out.extend(plain.into_iter().take(4).map(|k| json!([k, true, if no { "no" } else { "yes" }])));
    if no {
        let mut top: Vec<usize> = inl.iter().cloned().filter(|&k| i(&sites[k]["depth"]) == 1 && size(k) >= 3).collect();
        top.sort_by_key(|&k| (-size(k), i(&sites[k]["seq"])));
        out.extend(top.into_iter().take(4).map(|k| json!([k, false, "no"])));
    }
    json!(out)
}

/// resolve_pad's choice (c2force.py): the colour whose growth puts a hole right below frame offset `off`. An ESP
/// frame: the colour wholly below `off` with the highest top; an EBP frame: the colour at or above `off` with the
/// lowest base (the first of equals, in the packer's order).
/// IN {cols: [{c, members: [[member index, offset, size]]}], ebp: bool, off} -> {col: index into cols, b, t} | {none: true}
fn resolve_pad(inp: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    let i = |v: &serde_json::Value| v.as_i64().unwrap_or(0);
    let off = i(&inp["off"]);
    let ext: Vec<(usize, i64, i64)> = inp["cols"].as_array().into_iter().flatten().enumerate().map(|(k, c)| {
        let m: Vec<&serde_json::Value> = c["members"].as_array().into_iter().flatten().collect();
        (k, m.iter().map(|x| i(&x[1])).min().unwrap_or(0), m.iter().map(|x| i(&x[1]) + i(&x[2])).max().unwrap_or(0))
    }).collect();
    let mut pick: Option<(usize, i64, i64)> = None;
    for &(k, b, t) in &ext {
        if inp["ebp"].as_bool().unwrap_or(false) {
            if b >= off && pick.map_or(true, |p| b < p.1) {
                pick = Some((k, b, t));
            }
        } else if t <= off && pick.map_or(true, |p| t > p.2) {
            pick = Some((k, b, t));
        }
    }
    match pick {
        Some((k, b, t)) => json!({"col": k, "b": b, "t": t}),
        None => json!({"none": true}),
    }
}

/// _stem (c2force.py): `_it$62639`, `_it$`, `_it`, `it` -> `it`; None for `$T123`, `tv45`, `@7`.
fn stem(name: &str) -> Option<&str> {
    if name.is_empty() || name.starts_with('$') || name.starts_with('@') {
        return None;
    }
    if name.len() > 2 && name.starts_with("tv") && name[2..].chars().all(|c| c.is_numeric()) {
        return None;
    }
    let b = name.strip_prefix('_').unwrap_or(name);
    let (st, rest) = match b.find('$') {
        Some(i) => (&b[..i], &b[i + 1..]),
        None => (b, ""),
    };
    if st.is_empty() || st.contains('#') || !rest.chars().all(|c| c.is_numeric()) {
        return None;
    }
    Some(st)
}

/// name_map (c2force.py): the frame element names of one function's directive lines as the function has them now.
/// IN {groups: {stem: [name ..]}, names: [name ..]} -> {map: [[written, current]], say: [line], exit: message | null}
fn name_map(inp: &serde_json::Value) -> serde_json::Value {
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    let group = |st: &str| -> Vec<&str> { inp["groups"][st].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect() };
    let cands = |st: &str, g: &[&str]| -> String {
        let a: Vec<String> = g.iter().enumerate().map(|(k, nm)| format!("{} (#{})", nm, k + 1)).collect();
        let b: Vec<String> = (0..g.len()).map(|k| format!("_{}#{}", st, k + 1)).collect();
        format!("the function's _{} elements: {}: write {}", st, if a.is_empty() { "none".to_string() } else { a.join(", ") },
            if b.is_empty() { "another name".to_string() } else { b.join(" / ") })
    };
    let have: HashSet<&str> = inp["groups"].as_object().into_iter().flat_map(|o| o.values()).flat_map(|g| g.as_array().into_iter().flatten()).filter_map(|x| x.as_str()).collect();
    let (mut map, mut say): (Vec<(String, String)>, Vec<String>) = (vec![], vec![]);
    let mut old: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let done = |map: &Vec<(String, String)>, say: &Vec<String>, exit: Option<String>| json!({"map": map, "say": say, "exit": exit});
    for v in inp["names"].as_array().into_iter().flatten().filter_map(|x| x.as_str()) {
        let sharp = match v.rfind('#') {
            Some(i) if i > 0 && v.matches('#').count() == 1 && i + 1 < v.len() && v[i + 1..].chars().all(|c| c.is_numeric()) && !v.starts_with('@') => Some((&v[..i], &v[i + 1..])),
            _ => None,
        };
        if let Some((base, num)) = sharp {
            let st = stem(base);
            let g = st.map(group).unwrap_or_default();
            let k = num.parse::<usize>().unwrap_or(usize::MAX);
            if st.is_none() || k < 1 || k > g.len() {
                return done(&map, &say, Some(format!("c2force: no frame element {}; {}", v, cands(st.unwrap_or(base), &g))));
            }
            if !map.iter().any(|x| x.0 == v) {
                let suf = match if k < 20 { k } else { k % 10 } { 1 => "st", 2 => "nd", 3 => "rd", _ => "th" };
                say.push(format!("# {} -> {} (the {}{} of the {} _{} element(s) by scope number)", v, g[k - 1], k, suf, g.len(), st.unwrap()));
                map.push((v.to_string(), g[k - 1].to_string()));
            } else {
                map.iter_mut().filter(|x| x.0 == v).for_each(|x| x.1 = g[k - 1].to_string());
            }
        } else if let (Some(i), Some(st)) = (v.rfind('$'), stem(v)) {
            if i + 1 < v.len() && v[i + 1..].chars().all(|c| c.is_numeric()) {
                old.entry(st).or_default().insert(v);
            }
        }
    }
    for (st, vs) in &old {
        let g = group(st);
        let mut miss: Vec<&str> = vs.iter().filter(|v| !have.contains(**v)).cloned().collect();
        miss.sort_by_key(|v| v.rsplit('$').next().and_then(|n| n.parse::<u128>().ok()).unwrap_or(0));
        if miss.is_empty() || g.len() < 2 {
            continue;
        }
        if miss.len() == vs.len() && vs.len() == g.len() {
            for (v, nm) in miss.iter().zip(g.iter()) {
                match map.iter_mut().find(|x| x.0 == *v) {
                    Some(x) => x.1 = nm.to_string(),
                    None => map.push((v.to_string(), nm.to_string())),
                }
                say.push(format!("# renumbered {} -> {} (by order among the {} _{} elements; an edit before the function shifted the \
scope numbers: update the file, or write _{}#{})", v, nm, g.len(), st, st, g.iter().position(|x| x == nm).unwrap() + 1));
            }
        } else {
            for v in &miss {
                say.push(format!("# no frame element {}; {}", v, cands(st, &g)));
            }
        }
    }
    done(&map, &say, None)
}

/// orig_rows64 (c2force.py): rows [offset, key] of an original x64 listing's text (`+0x0000  mov ...` lines, or the
/// orig.s form `VA mnemonic operands`), in x64check.listing's spelling.
fn orig_rows64(text: &str) -> Result<serde_json::Value, String> {
    use regex::Regex;
    use serde_json::json;
    let re1 = Regex::new(r"^\s*(\+0x[0-9a-f]+)\s+(\S+)\s*(.*?)\s*$").unwrap();
    let re2 = Regex::new(r"^\s*(?:0x)?([0-9a-fA-F]{6,}):?\s+([a-z][\w.]*)\s*(.*?)\s*$").unwrap();
    let ws = Regex::new(r"\s+").unwrap();
    let rip = Regex::new(r"\[rip[^\]]*\]").unwrap();
    let reg = Regex::new(r"\[|^r\w+$").unwrap();
    let hex = Regex::new(r"^0x[0-9a-f]+$").unwrap();
    let (mut rows, mut absl): (Vec<(String, String)>, Vec<(i64, String, String)>) = (vec![], vec![]);
    for ln in text.split('\n') {
        let Some(m) = re1.captures(ln) else {
            if let Some(m2) = re2.captures(ln) {
                let va = i64::from_str_radix(&m2[1], 16).map_err(|e| e.to_string())?;
                absl.push((va, m2[2].to_string(), ws.replace_all(&m2[3], " ").to_string()));
            }
            continue;
        };
        let mn = &m[2];
        let mut ops = rip.replace_all(&ws.replace_all(&m[3], " "), "[rip]").to_string();
        if mn == "call" && !reg.is_match(&ops) {
            ops = "<target>".to_string();
        }
        rows.push((m[1].to_string(), format!("{} {}", mn, ops).trim().to_string()));
    }
    if rows.is_empty() && !absl.is_empty() {
        let base = absl[0].0;
        let end = absl[absl.len() - 1].0 + 16;
        for (va, mn, ops) in &absl {
            let mut ops = rip.replace_all(ops, "[rip]").to_string();
            if (mn == "call" || mn.starts_with('j')) && hex.is_match(&ops) {
                let t = i64::from_str_radix(&ops[2..], 16).map_err(|e| e.to_string())?;
                ops = if base <= t && t < end { format!("+0x{:x}", t - base) } else { "<target>".to_string() };
            } else if mn == "call" && !reg.is_match(&ops) {
                ops = "<target>".to_string();
            }
            let d = va - base;
            let off = if d < 0 { format!("+0x-{:03x}", -d) } else { format!("+0x{:04x}", d) };
            rows.push((off, format!("{} {}", mn, ops).trim().to_string()));
        }
    }
    Ok(json!(rows))
}

/// A PE file as pefile's get_memory_mapped_image gives it: (image base, the mapped bytes, .text's rva range).
pub(crate) fn pe_image(path: &str) -> Result<(u64, Vec<u8>, usize, usize), String> {
    let d = std::fs::read(path).map_err(|e| format!("{}: {}", path, e))?;
    let u16at = |o: usize| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).ok_or("short PE file".to_string());
    let u32at = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).ok_or("short PE file".to_string());
    let pe = u32at(0x3c)?;
    if d.get(pe..pe + 4) != Some(b"PE\0\0") || u16at(pe + 24)? != 0x10b {
        return Err("not a 32-bit PE file".to_string());
    }
    let (nsec, optsz) = (u16at(pe + 6)?, u16at(pe + 20)?);
    let base = u32at(pe + 24 + 28)? as u64;
    let hdr = u32at(pe + 24 + 60)?;
    let mut img: Vec<u8> = d[..hdr.min(d.len())].to_vec();
    let (mut lo, mut hi) = (0, 0);
    for k in 0..nsec {
        let h = pe + 24 + optsz + 40 * k;
        let (vsize, va, rsize, raw) = (u32at(h + 8)?, u32at(h + 12)?, u32at(h + 16)?, u32at(h + 20)?);
        if img.len() < va + vsize.max(rsize) {
            img.resize(va + vsize.max(rsize), 0);
        }
        let n = rsize.min(d.len().saturating_sub(raw));
        img[va..va + n].copy_from_slice(&d[raw..raw + n]);
        if d.get(h..h + 8).map_or(false, |nm| nm.iter().take_while(|c| **c != 0).eq(b".text".iter())) && hi == 0 {
            (lo, hi) = (va, va + vsize);
        }
    }
    if hi == 0 {
        return Err("no .text section".to_string());
    }
    Ok((base, img, lo, hi))
}

/// hookchk (c2force.py), the x86 register point at `at` in the pristine c2.dll `path`: the hooked instructions decode
/// and are >= 5 bytes, a `mov [reg+0x10], reg` follows within 12 instructions, and no rel8 / rel32 jmp, jcc or call
/// byte pattern in .text lands inside the displaced bytes. -> [problem]
fn hookchk(path: &str, at: u64) -> Result<serde_json::Value, String> {
    use iced_x86::{Code, Decoder, DecoderOptions, Instruction, OpKind, Register};
    let (base, img, lo, hi) = pe_image(path)?;
    let off = at.checked_sub(base).ok_or("the point is below the image base")? as usize;
    let code = img.get(off..(off + 64).min(img.len())).ok_or("the point is outside the image")?;
    let mut dec = Decoder::with_ip(32, code, at, DecoderOptions::NONE);
    let mut ins: Vec<Instruction> = vec![];
    while dec.can_decode() {
        let i = dec.decode();
        if i.is_invalid() {
            break;
        }
        ins.push(i);
    }
    let (mut n, mut k, mut probs): (u64, usize, Vec<String>) = (0, 0, vec![]);
    while n < 5 && k < ins.len() {
        n += ins[k].len() as u64;
        k += 1;
    }
    if n < 5 {
        probs.push(format!("fewer than 5 bytes decode at {:x}", at));
    }
    let gp32 = |r: Register| r.is_gpr32();
    if !ins.iter().take(12).any(|i| i.code() == Code::Mov_rm32_r32 && i.op0_kind() == OpKind::Memory && gp32(i.memory_base()) &&
        i.memory_index() == Register::None && i.memory_displacement64() == 0x10 && i.segment_prefix() == Register::None && gp32(i.op1_register())) {
        probs.push(format!("no `mov [gr+0x10], reg` (gr.color) within 12 instructions of {:x}", at));
    }
    let i32at = |o: usize| i32::from_le_bytes([img[o], img[o + 1], img[o + 2], img[o + 3]]) as i64;
    for o in lo..hi.saturating_sub(1).min(img.len().saturating_sub(6)) {
        let b = img[o];
        let tg = if (b == 0xe8 || b == 0xe9) && o + 5 <= hi {
            Some(base as i64 + o as i64 + 5 + i32at(o + 1))
        } else if b == 0x0f && (0x80..=0x8f).contains(&img[o + 1]) && o + 6 <= hi {
            Some(base as i64 + o as i64 + 6 + i32at(o + 2))
        } else if (0x70..=0x7f).contains(&b) || b == 0xeb {
            Some(base as i64 + o as i64 + 2 + (img[o + 1] as i8) as i64)
        } else {
            None
        };
        if let Some(t) = tg {
            if (at as i64) < t && t < (at + n) as i64 {
                probs.push(format!("{:x} may branch into the displaced bytes {:x}..{:x}", base as usize + o, at, at + n));
            }
        }
    }
    Ok(serde_json::json!(probs))
}

pub(crate) fn decode32(img: &[u8], base: u64, lo: u64, hi: u64) -> Vec<iced_x86::Instruction> {
    let (a, b) = (lo.saturating_sub(base) as usize, (hi.saturating_sub(base) as usize).min(img.len()));
    if lo < base || a >= b {
        return vec![];
    }
    let mut dec = iced_x86::Decoder::with_ip(32, &img[a..b], lo, iced_x86::DecoderOptions::NONE);
    dec.iter().take_while(|i| !i.is_invalid()).collect()
}

/// hookchk64 (c2force.py): the NColor decision point of cl 17.00's c2.dll (a 32-bit image).
/// IN {path, at, dpa, ffo, covered, best | null, nranges, func: [first, end], names: {ffo, covered, best, dpa: text}}
fn hookchk64(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    use iced_x86::{Code, Mnemonic, OpKind, Register};
    let num = |k: &str| inp[k].as_u64();
    let txt = |k: &str| inp["names"][k].as_str().unwrap_or("").to_string();
    let (base, img, lo, hi) = pe_image(inp["path"].as_str().unwrap_or(""))?;
    let at = num("at").ok_or("no at")?;
    let dpa = num("dpa").ok_or("no dpa")?;
    let mut probs: Vec<String> = vec![];
    let callto = |i: &iced_x86::Instruction, t: u64| i.mnemonic() == Mnemonic::Call && matches!(i.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch16) && i.near_branch_target() == t;
    if !decode32(&img, base, at - 24, at).iter().any(|i| callto(i, dpa) && i.ip() + i.len() as u64 + 16 > at) {
        probs.push(format!("no `call {}` (NColDeterminePhysregAvail) just before {:x}", txt("dpa"), at));
    }
    let ins = decode32(&img, base, at, at + 32);
    let (mut n, mut k) = (0u64, 0usize);
    while n < 5 && k < ins.len() {
        n += ins[k].len() as u64;
        k += 1;
    }
    if n < 5 {
        probs.push(format!("fewer than 5 bytes decode at {:x}", at));
    }
    let best = num("best");
    for f in ["ffo", "covered", "best"] {
        let Some(v) = num(f) else { if f == "best" { continue } else { return Err(format!("no {}", f)) } };
        let a = v.checked_sub(base).ok_or("an address below the image")? as usize;
        if img.get(a..a + 3) != Some(&[0x55, 0x8b, 0xec][..]) {
            probs.push(format!("{} {} does not begin `push ebp; mov ebp, esp`", f, txt(f)));
        }
    }
    if let Some(best) = best {
        let body = decode32(&img, base, dpa, dpa + 0x600);
        let ok = body.iter().enumerate().any(|(k, i)| callto(i, best) && body[k.saturating_sub(8)..k].iter().find(|x| x.mnemonic() == Mnemonic::Push)
            .map_or(false, |x| x.code() == Code::Push_rm32 && x.op0_kind() == OpKind::Memory && x.memory_base() == Register::EBP && x.memory_index() == Register::None &&
                x.memory_displacement64() == 0x1c && x.segment_prefix() == Register::None));
        if !ok {
            probs.push(format!("best: DPA ({}) does not call {} with its &benefit ([ebp+0x1c]) as &nRanges", txt("dpa"), txt("best")));
        }
        let pcr = decode32(&img, base, at - 0x30, at);
        let lea = pcr.iter().any(|i| i.code() == Code::Lea_r32_m && i.op0_register() == Register::EAX && i.memory_base() == Register::ESP && i.memory_index() == Register::None &&
            i.memory_displacement64() == 0x20 && i.segment_prefix() == Register::None);
        if inp["nranges"].as_str() != Some("s8") || !lea {
            probs.push(format!("best: PCR does not pass [esp+0x20] as DPA's &benefit before {:x} (nranges {})", at, inp["nranges"].as_str().unwrap_or("None")));
        }
    }
    let (f0, f1) = (inp["func"][0].as_u64().ok_or("no func")?, inp["func"][1].as_u64().ok_or("no func")?);
    let starts: std::collections::HashSet<u64> = decode32(&img, base, f0, f1).iter().map(|i| i.ip()).collect();
    let i32at = |o: usize| i32::from_le_bytes([img[o], img[o + 1], img[o + 2], img[o + 3]]) as i64;
    for o in lo..hi.saturating_sub(1).min(img.len().saturating_sub(6)) {
        let b = img[o];
        let tg = if (b == 0xe8 || b == 0xe9) && o + 5 <= hi {
            Some(base as i64 + o as i64 + 5 + i32at(o + 1))
        } else if b == 0x0f && (0x80..=0x8f).contains(&img[o + 1]) && o + 6 <= hi {
            Some(base as i64 + o as i64 + 6 + i32at(o + 2))
        } else if (0x70..=0x7f).contains(&b) || b == 0xeb {
            Some(base as i64 + o as i64 + 2 + (img[o + 1] as i8) as i64)
        } else {
            None
        };
        let va = base + o as u64;
        if let Some(t) = tg {
            if (at as i64) < t && t < (at + n) as i64 && !(f0 <= va && va < f1 && !starts.contains(&va)) {
                probs.push(format!("{:x} may branch into the displaced bytes {:x}..{:x}", va, at, at + n));
            }
        }
    }
    Ok(serde_json::json!(probs))
}

/// iced's Intel syntax with fixed options: the text the shape checks are written against.
pub(crate) struct Fmt(iced_x86::IntelFormatter);

impl Fmt {
    pub(crate) fn new() -> Fmt {
        use iced_x86::Formatter;
        let mut f = iced_x86::IntelFormatter::new();
        let o = f.options_mut();
        o.set_hex_prefix("0x");
        o.set_hex_suffix("");
        o.set_uppercase_hex(false);
        o.set_space_after_operand_separator(true);
        o.set_space_between_memory_add_operators(true);
        o.set_memory_size_options(iced_x86::MemorySizeOptions::Always);
        o.set_show_branch_size(false);
        o.set_branch_leading_zeros(false);
        o.set_rip_relative_addresses(true);
        o.set_small_hex_numbers_in_decimal(true);
        o.set_signed_immediate_operands(false);
        o.set_signed_memory_displacements(true);
        o.set_displacement_leading_zeros(false);
        o.set_leading_zeros(false);
        Fmt(f)
    }
    pub(crate) fn text(&mut self, i: &iced_x86::Instruction) -> String {
        use iced_x86::Formatter;
        let mut s = String::new();
        self.0.format(i, &mut s);
        s
    }
}

/// A 32-bit PE image with listings of byte ranges (the installer's shape checks).
struct Dll {
    base: u64,
    img: Vec<u8>,
    fmt: Fmt,
}

impl Dll {
    fn open(path: &str) -> Result<Dll, String> {
        let (base, img, _, _) = pe_image(path)?;
        Ok(Dll { base, img, fmt: Fmt::new() })
    }
    /// The texts of the instructions decoded from n bytes at lo (to the first one that does not decode).
    fn code(&mut self, lo: u64, n: u64) -> Vec<String> {
        let ins = decode32(&self.img, self.base, lo, lo + n);
        ins.iter().map(|i| self.fmt.text(i)).collect()
    }
}

/// `where` of the shape checks: the function an address lies in (Python's c2trace.containing, handed over).
fn shape_where(probs: &mut Vec<String>, r: &serde_json::Value, nm: &str, va: u64, name: &str) {
    if r.is_object() && (r["flags"].is_null() || r["flags"] == "function" || r["flags"] == "") && !r["symbol"].as_str().unwrap_or("").contains(name) {
        probs.push(format!("{}: {:x} is in {}, not {}", nm, va, r["symbol"].as_str().unwrap_or(""), name));
    }
}

/// shrink_shape (c2force.py): the shrinkwrap points of cl 17.00 x86's c2.dll.
/// IN {path, prolog, gate, locs, can, wrap, tls: [opt, mod, gsw, used], glob: [wvm, gsg, gsb], lists: [save, restore],
///     at: {prolog, gate, can, locs: {va, symbol, flags} | null}}
fn shrink_shape(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    let mut d = Dll::open(inp["path"].as_str().unwrap_or(""))?;
    let n = |k: &str| inp[k].as_u64().ok_or(format!("no {}", k));
    let (pro, gate, locs, can, wrap) = (n("prolog")?, n("gate")?, n("locs")?, n("can")?, n("wrap")?);
    let t = |k: &str, i: usize| inp[k][i].as_i64().ok_or(format!("no {}", k));
    let (opt, modu, gsw, used) = (t("tls", 0)?, t("tls", 1)?, t("tls", 2)?, t("tls", 3)?);
    let (wvm, gsg, gsb) = (t("glob", 0)?, t("glob", 1)?, t("glob", 2)?);
    let (save, rest) = (t("lists", 0)?, t("lists", 1)?);
    let disp = |v: i64| if v < 0 { format!("- 0x{:x}", -v) } else { format!("+ 0x{:x}", v) };
    let mut probs: Vec<String> = vec![];
    let need = |probs: &mut Vec<String>, nm: &str, va: u64, cond: bool, what: String| {
        if !cond {
            probs.push(format!("{}: {:x} is not {}", nm, va, what));
        }
    };
    let at_start = |r: &serde_json::Value, va: u64| !r.is_object() || r["va"].as_u64() == Some(va);
    let r = &inp["at"]["prolog"];
    shape_where(&mut probs, r, "shrinkwrap_prolog", pro, "MdmGenProlog");
    let head = d.code(pro, 16);
    need(&mut probs, "shrinkwrap_prolog", pro, at_start(r, pro) && head.len() >= 3 && head[..3] == ["push ebp", "mov ebp, esp", "and esp, 0xfffffff8"],
        "MdmGenProlog's entry (`push ebp; mov ebp, esp; and esp, -8`)".to_string());
    let body = d.code(pro, gate.saturating_sub(pro));
    need(&mut probs, "shrinkwrap_prolog", pro, body.iter().take(12).any(|x| x == "mov ebx, ecx"), "a function that keeps FUNC (ecx) in ebx".to_string());
    shape_where(&mut probs, &inp["at"]["gate"], "shrinkwrap_gate", gate, "MdmGenProlog");
    let tail_ok = body.len() >= 2 && body[body.len() - 2] == "mov ecx, ebx" && body[body.len() - 1] == format!("call 0x{:x}", can);
    let g16 = d.code(gate, 16);
    let g300 = d.code(gate, 0x300);
    need(&mut probs, "shrinkwrap_gate", gate, tail_ok && g16.first().map_or(false, |x| x == "cmp dword ptr [esp + 0x1c], 0") && g300.iter().any(|x| *x == format!("call 0x{:x}", wrap)),
        format!("the instruction after MdmGenProlog's `mov ecx, ebx; call MdmCanShrinkWrap` (0x{:x}; then MscShrinkWrap 0x{:x} is called)", can, wrap));
    let r = &inp["at"]["can"];
    shape_where(&mut probs, r, "shrinkwrap can", can, "MdmCanShrinkWrap");
    let cb = d.code(can, 0xb6);
    let want = [format!("cmp dword ptr [edi + 0x{:x}], 0", opt), format!("cmp dword ptr [0x{:x}], 0", wvm), "cmp dword ptr [ecx + 0x4c], 0".to_string(),
        "mov esi, dword ptr [ecx + 0xbc]".to_string(), "test esi, 0x4000000".to_string(), "mov edx, dword ptr [ecx + 0xc0]".to_string(),
        "test edx, 0xc00000".to_string(), "test esi, 0x801800".to_string(), "test dword ptr [eax + 0x20], 0x400".to_string(),
        format!("cmp dword ptr [0x{:x}], 0", gsg), format!("mov eax, dword ptr [edi + 0x{:x}]", modu),
        "test byte ptr [eax + 0x392], 1".to_string(), format!("cmp dword ptr [edi + 0x{:x}], 0", gsw), "test esi, 0x200000".to_string(),
        "test dl, 8".to_string(), "test byte ptr [ecx + 0x56], 1".to_string(), "test edx, 0x100".to_string(), format!("test byte ptr [0x{:x}], 1", gsb)];
    let (mut pos, mut ok, mut last) = (0usize, true, &want[0]);
    for w in &want {
        last = w;
        match cb[pos.min(cb.len())..].iter().position(|x| x == w) {
            Some(i) => pos += i + 1,
            None => { ok = false; break; }
        }
    }
    need(&mut probs, "shrinkwrap can", can, at_start(r, can) && ok,
        format!("MdmCanShrinkWrap with the tests the DLL names, in its order (first missing: `{}`)", last));
    shape_where(&mut probs, &inp["at"]["locs"], "shrinkwrap_locs", locs, "MscShrinkWrap");
    let pre = d.code(locs.saturating_sub(0x20), 0x20);
    let fl = d.code(locs, 16);
    let lea = |r: &str, v: i64| format!("lea {}, [ebp {}]", r, disp(v));
    need(&mut probs, "shrinkwrap_locs", locs, pre.last().map_or(false, |x| x.starts_with("call 0x")) && pre.iter().rev().take(3).any(|x| x == "mov ecx, esi") &&
        pre.contains(&lea("edx", save)) && pre.contains(&lea("eax", rest)) &&
        fl.len() >= 4 && fl[..4] == ["xor ecx, ecx", "xor edi, edi", "mov dword ptr [ebp - 0x30], ecx", "inc edi"] && wrap < locs && locs < wrap + 0x578,
        format!("the instruction after MscShrinkWrap's call of MscSWSaveRestoreLoc (FUNC in esi, the save lists at ebp{} and the restore lists at ebp{} passed to it; then the register loop `xor edi, edi; ...; inc edi`)",
            disp(save).replace(' ', ""), disp(rest).replace(' ', "")));
    let w = d.code(wrap, 0xc0);
    need(&mut probs, "shrinkwrap_locs", locs, w.contains(&format!("or dword ptr [ebx + 0x{:x}], eax", used)),
        format!("in a MscShrinkWrap that gathers the registers it places at TLS+0x{:x}", used));
    Ok(serde_json::json!(probs))
}

enum Want {
    S(String),
    R(regex::Regex),
}

fn full(re: &str) -> regex::Regex {
    regex::Regex::new(&format!("^(?:{})$", re)).unwrap()
}

impl Dll {
    fn fwd(&mut self, va: u64, n: usize) -> Vec<String> {
        let mut v = self.code(va, 16 * n as u64);
        v.truncate(n);
        v
    }
    /// True when the instructions ending at va are `want` (last first): every decode backwards is tried.
    fn before(&mut self, va: u64, want: &[Want]) -> bool {
        let Some(w) = want.first() else { return true };
        for b in 1..16u64 {
            let ins = decode32(&self.img, self.base, va.saturating_sub(b), va);
            let Some(i) = ins.first() else { continue };
            if i.len() as u64 != b {
                continue;
            }
            let t = self.fmt.text(i);
            let ok = match w { Want::S(x) => *x == t, Want::R(r) => r.is_match(&t) };
            if ok && self.before(va - b, &want[1..]) {
                return true;
            }
        }
        false
    }
    fn sweep(&mut self, lo: u64, hi: u64) -> (Vec<u64>, Vec<String>) {
        let ins = decode32(&self.img, self.base, lo, hi);
        (ins.iter().map(|i| i.ip()).collect(), ins.iter().map(|i| self.fmt.text(i)).collect())
    }
}

/// frame_shape (c2force.py): the frame points of a build's table (14.00 / 15.00: an object; 17.00 x86: a list).
/// IN {path, fr, rows: the index has rows, at: {"<va>": {va, symbol, flags} | null}, f17: FRAME17}
fn frame_shape(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    use serde_json::Value;
    let mut d = Dll::open(inp["path"].as_str().unwrap_or(""))?;
    let rows = inp["rows"].as_bool().unwrap_or(false);
    let fr = &inp["fr"];
    let h = |x: &Value| -> Result<u64, String> {
        match x {
            Value::String(t) => u64::from_str_radix(t, 16).map_err(|e| format!("{}: {}", t, e)),
            v => v.as_u64().ok_or("not a number".to_string()),
        }
    };
    let st = |x: &Value| x.as_str().unwrap_or("").to_string();
    let mut probs: Vec<String> = vec![];
    fn wher(d: &mut Dll, probs: &mut Vec<String>, inp: &serde_json::Value, rows: bool, nm: &str, va: u64, name: &str, entry: bool) {
        let r = &inp["at"][va.to_string()];
        let has = r.is_object();
        if has && (r["flags"].is_null() || r["flags"] == "function" || r["flags"] == "") && !r["symbol"].as_str().unwrap_or("").contains(name) {
            probs.push(format!("{}: {:x} is in {}, not {}", nm, va, r["symbol"].as_str().unwrap_or(""), name));
        } else if has && entry && r["va"].as_u64() != Some(va) {
            probs.push(format!("{}: {:x} is not {}'s entry ({:x})", nm, va, name, r["va"].as_u64().unwrap_or(0)));
        } else if entry {
            let f = d.fwd(va, 1);
            if (rows && !has) || f.first().map_or(false, |x| x == "int3" || x == "nop") || !d.before(va, &[Want::R(full(r"(ret|jmp|int3|nop)\b.*"))]) {
                probs.push(format!("{}: {:x} is not a function entry ({})", nm, va, if rows && !has { "the index has no function there" } else { "no return, jump or padding before it" }));
            }
        }
    }
    fn need(probs: &mut Vec<String>, nm: &str, va: u64, cond: bool, what: String) {
        if !cond {
            probs.push(format!("{}: {:x} is not {}", nm, va, what));
        }
    }
    let s = |x: &str| Want::S(x.to_string());
    if fr.is_object() {
        let l: Vec<u64> = fr["layout"].as_array().ok_or("no layout")?.iter().map(h).collect::<Result<_, _>>()?;
        if l.len() < 10 {
            return Err("a short layout".to_string());
        }
        let pts: Vec<(u64, String)> = fr["points"].as_array().ok_or("no points")?.iter().map(|p| Ok((h(&p[0])?, st(&p[1])))).collect::<Result<_, String>>()?;
        if pts.len() != 5 {
            return Err("not five points".to_string());
        }
        let ((p3, r3), (p4, r4), (p5, r5), (p6, r6), (p7, r7)) = (pts[0].clone(), pts[1].clone(), pts[2].clone(), pts[3].clone(), pts[4].clone());
        let fix = h(&fr["fix"])?;
        let oo = &fr["onoff"];
        let has_oo = oo.as_object().map_or(false, |o| !o.is_empty());
        let join = if has_oo { Some(h(&oo["join"][0])?) } else { None };
        wher(&mut d, &mut probs, inp, rows, "frame_3", p3, "Lower@", false);
        let f3 = d.fwd(p3, 12);
        let c = d.before(p3, &[Want::S(format!("mov dword ptr [{} + 0x{:x}], 8", r3, l[0]))]) &&
            f3.first().map_or(false, |t| full(&format!(r"mov \w+, dword ptr \[\w+ \+ 0x{:x}\]", l[6])).is_match(t));
        need(&mut probs, "frame_3", p3, c, format!("Lower's join after its padded node's `mov [{}+0x{:x}], 8` (then a node read, +0x{:x})", r3, l[0], l[6]));
        wher(&mut d, &mut probs, inp, rows, "frame_4", p4, "StkSetStackAlignment", false);
        let c = d.before(p4, &[Want::S(format!("mov dword ptr [{} + 0x{:x}], edi", r4, l[0])), Want::S(format!("jmp 0x{:x}", p4)),
                                Want::S(format!("mov edi, dword ptr [{} + 0x{:x}]", r4, l[0]))]) &&
            d.fwd(p4, 12).first().map_or(false, |t| t.starts_with(&format!("test dword ptr [{} + 0x{:x}], ", r4, l[4])));
        need(&mut probs, "frame_4", p4, c, format!("StkSetStackAlignment's join after it stored the alignment (`mov [{}+0x{:x}], edi`; the padded path's `mov edi, [{}+0x{:x}]; jmp`), then the flags test", r4, l[0], r4, l[0]));
        wher(&mut d, &mut probs, inp, rows, "frame_5", p5, "MdmInsertEntryExit", false);
        let f5 = d.fwd(p5, 12);
        let c = f5.len() > 1 && f5[0].starts_with(&format!("test byte ptr [{} + 0x{:x}], ", r5, l[2])) && f5[1].starts_with("jne ") &&
            f5.contains(&format!("test dword ptr [eax + 0x{:x}], 0x{:x}", l[7], l[8])) && f5.contains(&format!("call 0x{:x}", fix)) &&
            join.map_or(true, |j| f5[1] == format!("jne 0x{:x}", j));
        need(&mut probs, "frame_5", p5, c, format!("MdmInsertEntryExit's run-time-aligned test (`test byte [{}+0x{:x}]; jne` past the padded node's call 0x{:x})", r5, l[2], fix));
        wher(&mut d, &mut probs, inp, rows, "frame_6", p6, "MdmFixFrameAlignment", false);
        wher(&mut d, &mut probs, inp, rows, "frame fix", fix, "MdmFixFrameAlignment", true);
        let f6 = d.fwd(p6, 12);
        let pre6 = d.sweep(fix, p6).1;
        let data = st(&fr["data"]);
        let dv = u64::from_str_radix(data.get(1..).unwrap_or(""), 16).map_err(|e| e.to_string())?;
        let c = d.before(p6, &[Want::S(format!("mov eax, dword ptr [eax + 0x{:x}]", l[6])), Want::S(format!("mov eax, dword ptr [{}]", r6))]) &&
            f6.len() > 2 && (f6[0].starts_with("cmp eax, ") || f6[0].starts_with("test eax, eax")) &&
            f6[2] == format!("test dword ptr [eax + 0x{:x}], 0x{:x}", l[7], l[9]) &&
            pre6.iter().any(|t| t.contains(&format!("[0x{:x}]", dv))) &&
            pre6.iter().any(|t| t.starts_with(&format!("test dword ptr [{} + 0x{:x}], 0x{:x}", r6, l[4], l[5])));
        need(&mut probs, "frame_6", p6, c, format!("MdmFixFrameAlignment's relies test (node from `[{}]`, then `test [eax+0x{:x}], 0x{:x}`; the 8-byte-data global {} and the has-a-call bit read before it)", r6, l[7], l[9], data));
        wher(&mut d, &mut probs, inp, rows, "frame_7", p7, "MdmDetermineDoubleAlignAndFpo", false);
        let f7 = d.fwd(p7, 40);
        let dd = fr["dda"].as_str().unwrap_or("").to_string();
        let slot_re = full(r"([se])(-?)([0-9a-f]+)");
        let mut slots: Vec<String> = vec![];
        if !dd.is_empty() {
            for t in dd.split('|').next().unwrap_or("").split(',') {
                if let Some(m) = slot_re.captures(t) {
                    let n = u64::from_str_radix(&m[3], 16).map_err(|e| e.to_string())?;
                    slots.push(format!("dword ptr [{} {} {}]", if &m[1] == "s" { "esp" } else { "ebp" }, if m[2].is_empty() { "+" } else { &m[2] },
                        if n < 10 { n.to_string() } else { format!("0x{:x}", n) }));
                }
            }
        }
        let g: Vec<&str> = if dd.is_empty() { vec![] } else { dd.split('|').skip(1).collect() };
        let hexes = regex::Regex::new(r"[0-9a-f]+").unwrap();
        let mut gok = true;
        for x in &g {
            for y in hexes.find_iter(x) {
                let v = u128::from_str_radix(y.as_str(), 16).map_err(|e| e.to_string())?;
                gok &= f7.iter().any(|t| t.contains(&format!("0x{:x}", v)));
            }
        }
        let c = f7.first().map_or(false, |t| full(&format!(r"mov \w+, dword ptr \[{} \+ 0x{:x}\]", regex::escape(&r7), l[6])).is_match(t)) &&
            f7.iter().skip(1).take(4).any(|t| t.contains(&format!("+ 0x{:x}]", l[7]))) && f7.iter().skip(1).take(5).any(|t| t.ends_with(&format!(", 0x{:x}", l[8]))) &&
            slots.iter().all(|x| f7.iter().any(|t| t.contains(x))) && gok;
        need(&mut probs, "frame_7", p7, c, format!("MdmDetermineDoubleAlignAndFpo's node read before the weighing (`mov ..., [{}+0x{:x}]`, its padded test, then the score slots {} and the globals {})", r7, l[6], slots.join(", "), g.join("|")));
        if has_oo {
            let ent = h(&oo["entry"])?;
            let join = join.unwrap();
            wher(&mut d, &mut probs, inp, rows, "frame_8", ent, "MdmDetermineDoubleAlignAndFpo", true);
            let body = d.sweep(ent, p7).1;
            let gates: Vec<String> = oo["gates"].as_array().map(|a| a.iter().map(st).collect()).unwrap_or_default();
            let mut gates_ok = true;
            for x in &gates {
                let v = u64::from_str_radix(x.trim_start_matches('!'), 16).map_err(|e| e.to_string())?;
                gates_ok &= body.iter().any(|t| t.contains(&format!("[0x{:x}]", v)));
            }
            let (aflags, oy, lalign, abit) = (h(&oo["aflags"])?, h(&oo["oy"])?, h(&oo["lalign"])?, h(&oo["abit"])?);
            let ok8 = d.sweep(ent, p7 + 16).0.contains(&p7) &&
                body.iter().take(12).any(|t| full(r"mov (\w+), dword ptr \[e[sb]p \+ (?:0x)?[0-9a-f]+\]").is_match(t)) &&
                body.iter().take(14).any(|t| full(&format!(r"and dword ptr \[\w+ \+ 0x{:x}\], 0xffffffbf", l[4])).is_match(t)) &&
                body.iter().take(14).any(|t| full(&format!(r"and dword ptr \[\w+ \+ 0x{:x}\], 0x[0-9a-f]+", aflags)).is_match(t)) &&
                body.iter().any(|t| t.contains(&format!("[0x{:x}]", oy))) && gates_ok &&
                body.iter().any(|t| t.starts_with("test ") && t.ends_with(&format!(", 0x{:x}", lalign)));
            need(&mut probs, "frame_8", ent, ok8, format!("MdmDetermineDoubleAlignAndFpo's entry (the FUNC read from the stack, the FPO bit and the +0x{} word cleared, the /Oy global {}, the gates {} and the over-aligned-locals test 0x{} before point 7)",
                st(&oo["aflags"]), st(&oo["oy"]), gates.join(","), st(&oo["lalign"])));
            let fa = d.sweep(p7, p7 + 0x140).1;
            let c = fa.iter().any(|t| full(&format!(r"or \w+, 0x{:x}", abit | 0x100)).is_match(t)) &&
                fa.iter().any(|t| t.contains(&format!("+ 0x{:x}], ", aflags)) && t.starts_with("mov dword ptr"));
            need(&mut probs, "frame_8", ent, c, format!("followed by the aligned path (`or ..., 0x{:x}` stored to +0x{})", abit | 0x100, st(&oo["aflags"])));
            wher(&mut d, &mut probs, inp, rows, "frame_9", join, "MdmInsertEntryExit", false);
            let jr = st(&oo["join"][1]);
            let c = d.before(join, &[Want::S(format!("call 0x{:x}", fix))]) && d.fwd(join, 12).first().map_or(false, |t| t.ends_with(&format!("dword ptr [{}]", jr)));
            need(&mut probs, "frame_9", join, c, format!("the join after MdmInsertEntryExit's `call 0x{:x}` (then a read of [{}])", fix, jr));
            let (un, rs, rn) = (h(&oo["undo"][0])?, st(&oo["undo"][1]), st(&oo["undo"][2]));
            wher(&mut d, &mut probs, inp, rows, "frame_10", un, "MdmInsertEntryExit", false);
            let fu = d.fwd(un, 8);
            let c = fu.first().map_or(false, |t| *t == format!("test dword ptr [{} + 0x{:x}], 0x{:x}", rn, l[7], l[9] >> 1)) &&
                d.before(un, &[Want::R(full(r"je 0x[0-9a-f]+")), Want::R(full(&format!(r"cmp {}, \w+", rn))), Want::S(format!("mov {}, dword ptr [{} + 0x{:x}]", rn, rs, l[6]))]) &&
                fu.contains(&format!("and byte ptr [{} + 0x{:x}], 0x{:x}", r5, l[2], 0xff ^ l[3])) && un < p5 && p5 - un < 0x400;
            need(&mut probs, "frame_10", un, c, format!("MdmInsertEntryExit's hint test before it takes a frameless function's alignment away (`mov {}, [{}+0x{:x}]; cmp; je; test [{}+0x{:x}], 0x{:x}`, then `and byte [{}+0x{:x}]`)",
                rn, rs, l[6], rn, l[7], l[9] >> 1, r5, l[2]));
        }
        return Ok(serde_json::json!(probs));
    }
    let f = |k: &str| inp["f17"][k].as_u64().ok_or(format!("no {}", k));
    let (f_align, f_rt, f_hintw, f_node, f_nflags, f_padded, f_relies) = (f("align")?, f("rt")?, f("hintw")?, f("node")?, f("nflags")?, f("padded")?, f("relies")?);
    let v: Vec<u64> = fr.as_array().ok_or("no frame table")?.iter().map(h).collect::<Result<_, _>>()?;
    if v.len() < 7 {
        return Err("a short frame table".to_string());
    }
    let (ent, p2, hint) = (v[0], v[1], v[2]);
    wher(&mut d, &mut probs, inp, rows, "frame_1", ent, "MdmDetermineDoubleAlignAndFpo", true);
    let f1 = d.fwd(ent, 30);
    let c = f1.iter().take(12).any(|t| t == "mov esi, ecx") && f1.iter().take(12).any(|t| *t == format!("and dword ptr [edi + 0x{:x}], 0", v[6])) &&
        f1.iter().take(14).any(|t| t.starts_with(&format!("and dword ptr [esi + 0x{:x}], ", f_hintw))) && f1.iter().any(|t| t.contains(&format!("[edi + 0x{:x}]", v[3])));
    need(&mut probs, "frame_1", ent, c, format!("MdmDetermineDoubleAlignAndFpo's entry (FUNC in ecx, the TLS word +0x{:x} cleared, the hint word +0x{:x} cleared, the /Oy word +0x{:x} read)", v[6], f_hintw, v[3]));
    wher(&mut d, &mut probs, inp, rows, "frame_2", p2, "MdmDetermineDoubleAlignAndFpo", false);
    let f2 = d.fwd(p2, 10);
    let c = f2.first().map_or(false, |t| *t == format!("test ebx, 0x{:x}", hint)) && f2.iter().any(|t| t == "mov eax, dword ptr [ebp - 4]") && f2.iter().any(|t| t == "imul eax, 3") &&
        d.before(p2, &[Want::R(full(r"je 0x[0-9a-f]+")), s("test eax, eax"), Want::R(full(r"call 0x[0-9a-f]+"))]) && ent < p2 && p2 < ent + 0x200;
    need(&mut probs, "frame_2", p2, c, format!("the hint test after MdmCanDoubleAlign (`call; test eax, eax; je`, then `test ebx, 0x{:x}` and the weights at ebp-4..)", hint));
    if v.len() >= 14 {
        let (p3, p4, p5, fix, p6) = (v[8], v[9], v[10], v[11], v[12]);
        wher(&mut d, &mut probs, inp, rows, "frame_3", p3, "Lower@", false);
        let c = d.fwd(p3, 12).first().map_or(false, |t| *t == format!("test dword ptr [edi + 0x{:x}], 0x{:x}", f_hintw, hint)) &&
            d.before(p3, &[Want::R(full(r"jne 0x[0-9a-f]+")), s("test ecx, ecx"), Want::S(format!("mov ecx, dword ptr [eax + 0x{:x}]", f_node))]);
        need(&mut probs, "frame_3", p3, c, format!("Lower's hint test after its node test (`mov ecx, [eax+0x{:x}]; test; jne`, then `test [edi+0x{:x}], 0x{:x}`)", f_node, f_hintw, hint));
        wher(&mut d, &mut probs, inp, rows, "frame_4", p4, "StkSetStackAlignment", false);
        let c = d.before(p4, &[Want::S(format!("mov dword ptr [esi + 0x{:x}], edi", f_align))]) &&
            d.fwd(p4, 12).first().map_or(false, |t| *t == format!("test byte ptr [esi + 0x{:x}], 8", f_hintw));
        need(&mut probs, "frame_4", p4, c, format!("StkSetStackAlignment after it stored 4 (`mov [esi+0x{:x}], edi`, then `test byte [esi+0x{:x}], 8`)", f_align, f_hintw));
        wher(&mut d, &mut probs, inp, rows, "frame_5", p5, "MdmInsertEntryExit", false);
        let f5 = d.fwd(p5, 6);
        let tg = f5.get(3).and_then(|t| full(r"jne 0x([0-9a-f]+)").captures(t).and_then(|m| u64::from_str_radix(&m[1], 16).ok()));
        let c = f5.len() >= 2 && f5[0] == "mov eax, dword ptr [esi]" && f5[1] == format!("mov eax, dword ptr [eax + 0x{:x}]", f_node) &&
            d.before(p5, &[Want::R(full(r"jne 0x[0-9a-f]+")), Want::S(format!("test byte ptr [esi + 0x{:x}], 1", f_rt))]) &&
            tg.map_or(false, |t| { let w = d.fwd(t, 6); w.contains(&format!("test dword ptr [eax + 0x{:x}], 0x{:x}", f_nflags, f_padded)) && w.contains(&format!("call 0x{:x}", fix)) });
        need(&mut probs, "frame_5", p5, c, format!("MdmInsertEntryExit's node read after its run-time-aligned test (the padded path calling 0x{:x})", fix));
        wher(&mut d, &mut probs, inp, rows, "frame_6", p6, "MdmFixFrameAlignment", false);
        wher(&mut d, &mut probs, inp, rows, "frame fix", fix, "MdmFixFrameAlignment", true);
        let f6 = d.fwd(p6, 4);
        let c = d.before(p6, &[Want::S(format!("mov eax, dword ptr [eax + 0x{:x}]", f_node)), s("mov eax, dword ptr [edx]")]) &&
            f6.len() > 2 && f6[0] == "test eax, eax" && f6[2] == format!("test dword ptr [eax + 0x{:x}], 0x{:x}", f_nflags, f_relies) &&
            d.sweep(fix, p6).1.iter().any(|t| t.contains(&format!("+ 0x{:x}]", v[13])));
        need(&mut probs, "frame_6", p6, c, format!("MdmFixFrameAlignment's relies test (node from `[edx]`, then `test [eax+0x{:x}], 0x{:x}`; the TLS word +0x{:x} read before it)", f_nflags, f_relies, v[13]));
    }
    Ok(serde_json::json!(probs))
}

/// The byte scan of the installer checks: every rel8 / rel32 jmp, jcc or call byte pattern of .text whose target
/// lies inside a span's displaced bytes. IN {path, spans: [[at, n]]} -> [[span index, address of the pattern]]
fn branch_scan(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    let (base, img, lo, hi) = pe_image(inp["path"].as_str().unwrap_or(""))?;
    let spans: Vec<(i64, i64)> = inp["spans"].as_array().into_iter().flatten().map(|x| (x[0].as_i64().unwrap_or(0), x[1].as_i64().unwrap_or(0))).collect();
    let i32at = |o: usize| i32::from_le_bytes([img[o], img[o + 1], img[o + 2], img[o + 3]]) as i64;
    let mut out: Vec<(usize, u64)> = vec![];
    for o in lo..hi.saturating_sub(1).min(img.len().saturating_sub(6)) {
        let b = img[o];
        let tg = if (b == 0xe8 || b == 0xe9) && o + 5 <= hi {
            base as i64 + o as i64 + 5 + i32at(o + 1)
        } else if b == 0x0f && (0x80..=0x8f).contains(&img[o + 1]) && o + 6 <= hi {
            base as i64 + o as i64 + 6 + i32at(o + 2)
        } else if (0x70..=0x7f).contains(&b) || b == 0xeb {
            base as i64 + o as i64 + 2 + (img[o + 1] as i8) as i64
        } else {
            continue;
        };
        for (k, (at, n)) in spans.iter().enumerate() {
            if *at < tg && tg < at + n {
                out.push((k, base + o as u64));
            }
        }
    }
    Ok(serde_json::json!(out))
}

mod hookmore;

/// unspill_votes (tools/c2force.py): aligned instructions where ours has an immediate and the original an integer
/// register. IN {ours: [[mn, ops]], orig: [[mn, ops]]} -> [[k<value>, register, count]] in first-vote order.
fn unspill_votes(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    let two = regex::Regex::new(r"^\s*(st\(\d\))\s*,\s*(st\(\d\))\s*$").unwrap();
    let side = |v: &serde_json::Value| -> Result<Vec<(String, Vec<String>)>, String> {
        let mut out = vec![];
        for x in v.as_array().ok_or("no listing")? {
            let (mn, ops) = (x[0].as_str().ok_or("mn")?, x[1].as_str().ok_or("ops")?);
            let (mn, mut ops) = (mn.to_lowercase(), ops.to_lowercase());
            if mn.starts_with('f') {
                if let Some(m) = two.captures(&ops) {
                    ops = if &m[1] == "st(0)" { m[2].to_string() } else { m[1].to_string() };
                }
            }
            let l = if ops.trim().is_empty() { vec![] } else { ops.split(',').map(|o| o.trim().to_string()).collect() };
            out.push((mn, l));
        }
        Ok(out)
    };
    let (ours, orig) = (side(&inp["ours"])?, side(&inp["orig"])?);
    let key = |x: &(String, Vec<String>)| format!("{}\x1f{}", x.0, x.1.iter().map(|o| if o.contains('[') { "M" } else { "V" }).collect::<Vec<_>>().join("\x1f"));
    let (a, b): (Vec<String>, Vec<String>) = (ours.iter().map(key).collect(), orig.iter().map(key).collect());
    let (x, y) = metrics::intern(&a, &b);
    let imm = regex::Regex::new(r"^-?(?:0x[0-9a-f]+|\d+)$").unwrap();
    let reg = regex::Regex::new(r"^(?:e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp)$").unwrap();
    let mut votes: Vec<(String, String, u64)> = vec![];
    for (tag, i1, i2, j1, j2) in metrics::opcodes(&x, &y) {
        if !matches!(tag, metrics::Tag::Equal | metrics::Tag::Replace) || i2 - i1 != j2 - j1 {
            continue;
        }
        for (i, j) in (i1..i2).zip(j1..j2) {
            if a[i] != b[j] {
                continue;
            }
            for (p, q) in ours[i].1.iter().zip(orig[j].1.iter()) {
                if !(imm.is_match(p) && reg.is_match(q)) {
                    continue;
                }
                let (neg, t) = match p.strip_prefix('-') { Some(t) => (true, t), None => (false, p.as_str()) };
                let v = match t.strip_prefix("0x") {
                    Some(h) => i128::from_str_radix(h, 16),
                    None => t.parse::<i128>(),
                }.map_err(|e| e.to_string())?;
                let v = if neg { -v } else { v };
                let w: u32 = match q.as_str() {
                    "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch" | "dh" => 8,
                    "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" => 16,
                    _ => 32,
                };
                let mut v = v & ((1i128 << w) - 1);
                if v >= 1i128 << (w - 1) {
                    v -= 1i128 << w;
                }
                let wide = match q.as_str() {
                    "al" | "ah" | "ax" => "eax", "bl" | "bh" | "bx" => "ebx", "cl" | "ch" | "cx" => "ecx", "dl" | "dh" | "dx" => "edx",
                    "si" => "esi", "di" => "edi", "bp" => "ebp", r => r,
                };
                let k = format!("k{}", v);
                match votes.iter_mut().find(|e| e.0 == k && e.1 == wide) {
                    Some(e) => e.2 += 1,
                    None => votes.push((k, wide.to_string(), 1)),
                }
            }
        }
    }
    Ok(serde_json::json!(votes))
}

/// unwind64 and frame_sig64's fragments (tools/c2force.py), on an AMD64 COFF object read as x64check.Coff reads it.
/// IN {path, section, value, extent} (the function's symbol) -> {saved: [register], frame, frags: count,
/// sig: [[begin, end, UNWIND_INFO hex]]}.
fn unwind64(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    let d = std::fs::read(inp["path"].as_str().ok_or("no path")?).map_err(|e| e.to_string())?;
    let u16at = |o: usize| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize).ok_or("short object".to_string());
    let u32at = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).ok_or("short object".to_string());
    if u16at(0)? != 0x8664 {
        return Err("not an AMD64 object".to_string());
    }
    let (nsec, symoff, nsym, opt) = (u16at(2)?, u32at(8)?, u32at(12)?, u16at(16)?);
    struct Sec {
        pdata: bool,
        data: Vec<u8>,
        relocs: Vec<(usize, usize)>,
    }
    let mut secs: Vec<Sec> = vec![];
    for k in 0..nsec {
        let h = 20 + opt + 40 * k;
        let nm = d.get(h..h + 8).ok_or("short object")?;
        let (rawsize, rawptr, relptr, nrel) = (u32at(h + 16)?, u32at(h + 20)?, u32at(h + 24)?, u16at(h + 32)?);
        u32at(h + 36)?;
        let mut relocs = vec![];
        for j in 0..nrel {
            u16at(relptr + 10 * j + 8)?;
            relocs.push((u32at(relptr + 10 * j)?, u32at(relptr + 10 * j + 4)?));
        }
        let data = if rawptr != 0 { d[rawptr.min(d.len())..(rawptr + rawsize).min(d.len())].to_vec() } else { vec![0; rawsize] };
        secs.push(Sec { pdata: nm.starts_with(b".pdata"), data, relocs });
    }
    let mut syms: std::collections::HashMap<usize, (i64, i64)> = Default::default();   // index -> (value, section)
    let mut k = 0;
    while k < nsym {
        let h = symoff + 18 * k;
        let b = d.get(h + 8..h + 18).ok_or("short symbol table")?;
        syms.insert(k, (u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64, i16::from_le_bytes([b[4], b[5]]) as i64));
        k += 1 + b[9] as usize;
    }
    let (fsec, lo, ext) = (inp["section"].as_i64().ok_or("section")?, inp["value"].as_i64().ok_or("value")?, inp["extent"].as_i64().ok_or("extent")?);
    let hi = lo + ext;
    const GPR: [&str; 16] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    let mut saved: std::collections::BTreeSet<String> = Default::default();
    let (mut frame, mut frags, mut sig): (Option<&str>, usize, Vec<(i64, i64, String)>) = (None, 0, vec![]);
    for sec in &secs {
        if !sec.pdata {
            continue;
        }
        let rel: std::collections::HashMap<usize, usize> = sec.relocs.iter().cloned().collect();
        let dd = &sec.data;
        let w = |o: usize| dd.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64).ok_or("short .pdata".to_string());
        let mut e = 0usize;
        while e + 11 < dd.len() {
            let here = e;
            e += 12;
            let (Some(b), Some(u)) = (rel.get(&here).and_then(|x| syms.get(x)), rel.get(&(here + 8)).and_then(|x| syms.get(x))) else { continue };
            if b.1 != fsec {
                continue;
            }
            let (b0, b1) = (b.0 + w(here)?, b.0 + w(here + 4)?);
            if !(lo <= b0 && b0 < hi) {
                continue;
            }
            frags += 1;
            if u.1 < 1 || u.1 as usize > secs.len() {
                return Err("the unwind symbol has no section".to_string());
            }
            let x = &secs[u.1 as usize - 1].data;
            let p = (u.0 + w(here + 8)?) as usize;
            let at = |o: usize| x.get(o).cloned().ok_or("short .xdata".to_string());
            let (n, fr) = (at(p + 2)? as usize, at(p + 3)?);
            sig.push((b0 - lo, b1 - lo, x[p.min(x.len())..(p + 4 + 2 * n).min(x.len())].iter().map(|c| format!("{:02x}", c)).collect()));
            let mut k = 0;
            while k < n {
                let c = at(p + 4 + 2 * k + 1)?;
                let (op, info) = (c & 15, (c >> 4) as usize);
                match op {
                    0 | 4 | 5 => { saved.insert(GPR[info].to_string()); }
                    8 | 9 => { saved.insert(format!("xmm{}", info)); }
                    3 => frame = Some(GPR[(fr & 15) as usize]),
                    _ => {}
                }
                k += 1 + match op { 1 => if info == 0 { 1 } else { 2 }, 4 | 8 => 1, 5 | 9 => 2, _ => 0 };
            }
        }
    }
    sig.sort();
    Ok(serde_json::json!({"saved": saved, "frame": frame, "frags": frags, "sig": sig}))
}

/// spill_count (tools/c2force.py): the memory / register votes per value over regmap's aligned instructions.
/// IN {ours, orig: [[mn, ops]] (normalised), offs: [offset per ours row], ops: {offset: [[register, name]]},
/// pairs: [[i, j]]} -> [[name, memory votes, register votes]]
fn spill_count(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    let side = |v: &serde_json::Value| -> Result<Vec<(String, String)>, String> {
        v.as_array().ok_or("no listing")?.iter().map(|x| Ok((x[0].as_str().ok_or("mn")?.to_string(), x[1].as_str().ok_or("ops")?.to_string()))).collect()
    };
    let (ours, orig) = (side(&inp["ours"])?, side(&inp["orig"])?);
    let reg = regex::Regex::new(r"^(?:\b(?:e?[abcd]x|[abcd][lh]|e?si|e?di|e?bp|e?sp|xmm[0-7]|mm[0-7])\b|\bst\(\d\))$").unwrap();
    let stack = regex::Regex::new(r"^(?:\w+ ptr )?\[(?:esp|ebp)(?: [+-] (?:0x)?[0-9a-f]+)?\]$").unwrap();
    let base = regex::Regex::new(r"\[(e[a-d]x|e[sd]i|ebp)(?: [+-] |\])").unwrap();
    fn wide(r: &str) -> String {
        let r = r.to_lowercase();
        if r.starts_with("xmm") {
            return r.chars().take(4).collect();
        }
        match r.as_str() {
            "al" | "ah" | "ax" => "eax", "bl" | "bh" | "bx" => "ebx", "cl" | "ch" | "cx" => "ecx", "dl" | "dh" | "dx" => "edx",
            "si" => "esi", "di" => "edi", "bp" => "ebp", x => x,
        }.to_string()
    }
    let int = |r: &str| !(r.starts_with("xmm") || r.starts_with("mm") || r.starts_with("st("));
    fn reloaded(seq: &[(String, String)], j: usize, r: &str, reg: &regex::Regex, stack: &regex::Regex) -> bool {
        let lo = j.saturating_sub(6);
        for q in (lo..j).rev() {
            let (mn, ops) = &seq[q];
            let dst = ops.split(',').next().unwrap_or("").trim();
            if reg.is_match(dst) && wide(dst) == r {
                let src = ops.split_once(',').map_or("", |x| x.1.trim());
                if mn == "mov" && reg.is_match(src) {
                    return reloaded(seq, q, &wide(src), reg, stack);
                }
                return mn == "mov" && stack.is_match(src);
            }
        }
        false
    }
    let mut votes: Vec<(String, u64, u64)> = vec![];
    let mut vote = |name: &str, mem: bool| {
        let k = match votes.iter().position(|e| e.0 == name) {
            Some(k) => k,
            None => { votes.push((name.to_string(), 0, 0)); votes.len() - 1 }
        };
        if mem { votes[k].1 += 1 } else { votes[k].2 += 1 }
    };
    let offs = inp["offs"].as_array().ok_or("offs")?;
    for p in inp["pairs"].as_array().ok_or("pairs")? {
        let (i, j) = (p[0].as_u64().ok_or("pair")? as usize, p[1].as_u64().ok_or("pair")? as usize);
        let (Some(a), Some(b), Some(o)) = (ours.get(i), orig.get(j), offs.get(i)) else { return Err("a pair outside the listings".to_string()) };
        let Some(vars) = inp["ops"].get(o.to_string()).and_then(|x| x.as_array()) else { continue };
        if a.0 != b.0 {
            continue;
        }
        let (xa, xb): (Vec<&str>, Vec<&str>) = (a.1.split(',').map(|x| x.trim()).collect(), b.1.split(',').map(|x| x.trim()).collect());
        if xa.len() != xb.len() {
            continue;
        }
        for (k, x) in xa.iter().enumerate() {
            if let (Some(ma), Some(mb)) = (base.captures(x), base.captures(xb[k])) {
                for v in vars {
                    let (r, name) = (v[0].as_str().ok_or("r")?, v[1].as_str().ok_or("name")?);
                    if r == &ma[1] && int(r) {
                        vote(name, reloaded(&orig, j, &mb[1], &reg, &stack) && !reloaded(&ours, i, r, &reg, &stack));
                    }
                }
                continue;
            }
            if !reg.is_match(x) {
                continue;
            }
            for v in vars {
                let (r, name) = (v[0].as_str().ok_or("r")?, v[1].as_str().ok_or("name")?);
                if r != wide(x) || !int(r) {
                    continue;
                }
                if stack.is_match(xb[k]) {
                    vote(name, true);
                } else if reg.is_match(xb[k]) {
                    let used = k > 0 || !["mov", "lea", "movzx", "movsx", "pop", "setne", "sete"].contains(&a.0.as_str());
                    vote(name, used && reloaded(&orig, j, &wide(xb[k]), &reg, &stack) && !reloaded(&ours, i, r, &reg, &stack));
                }
            }
        }
    }
    Ok(serde_json::json!(votes))
}

/// Python's repr of an ASCII str.
fn py_repr(t: &str) -> String {
    let q = if t.contains('\'') && !t.contains('"') { '"' } else { '\'' };
    let mut o = String::from(q);
    for c in t.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c == q => { o.push('\\'); o.push(c) }
            c if (c as u32) < 0x20 || c as u32 == 0x7f => o.push_str(&format!("\\x{:02x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push(q);
    o
}

/// read_more (tools/c2force.py) without its inline and frame lines' own checks (inline_line, frame_line: Python).
/// IN {path, lines, flow_kinds, flow_no_on} -> {out: [[kind, [fields]]], exit: text | null, after_frame}
fn read_more(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    let path = inp["path"].as_str().ok_or("path")?;
    let flow: Vec<&str> = inp["flow_kinds"].as_array().ok_or("flow_kinds")?.iter().filter_map(|x| x.as_str()).collect();
    let mut kinds: Vec<&str> = vec!["slot", "sswap", "order", "hold", "scratch", "corder", "cwidth", "csplit", "cjoin", "swap", "fpreg", "spill", "unspill", "pad", "inline", "inlinelog", "prio", "riscify", "frame", "dest"];
    kinds.extend(flow.iter());
    kinds.push("flowlog");
    let cut = regex::Regex::new(r"\s#.*").unwrap();
    let mut out: Vec<(String, Vec<Vec<String>>)> = vec![];
    for ln in inp["lines"].as_array().ok_or("lines")? {
        let ln = ln.as_str().ok_or("line")?;
        let ln = cut.replace(ln, "");
        let f: Vec<&str> = ln.split_whitespace().collect();
        if f.is_empty() || !kinds.contains(&f[0]) {
            continue;
        }
        let rest: Vec<String> = f[1..].iter().map(|x| x.to_string()).collect();
        match out.iter_mut().find(|e| e.0 == f[0]) {
            Some(e) => e.1.push(rest),
            None => out.push((f[0].to_string(), vec![rest])),
        }
    }
    let re = |t: &str| regex::Regex::new(&format!("^(?:{})$", t)).unwrap();
    let (num, snum) = (re(r"\d+"), re(r"-?(?:0x[0-9a-fA-F]+|\d+)"));
    let prio = re(r"first|last|same|(?:before|after):[^\s:#]+(?:#\d+)?|-?\d+");
    let corder = re(r"\S+(?: *< *\S+)+");
    let site = re(r"L?\d+(?:,L?\d+)?(?:#\d+)?");
    let slot = re(r"-?(?:0x[0-9a-fA-F]+|\d+)|p\d+");
    let mut exit: Option<(String, bool)> = None;
    let mut order: Vec<String> = vec![];
    {
        let mut check = |kind: &str, after: bool, test: &dyn Fn(&[String]) -> Option<String>| {
            if kind == "inlinelog" {
                order.push("inline".to_string());
            }
            order.push(kind.to_string());
            if kind == "cjoin" {
                order.push("frame".to_string());
            }
            if exit.is_some() {
                return;
            }
            for f in out.iter().find(|e| e.0 == kind).map(|e| e.1.as_slice()).unwrap_or(&[]) {
                if let Some(tail) = test(f) {
                    let mut all = vec![kind.to_string()];
                    all.extend(f.iter().cloned());
                    exit = Some((format!("c2force: {}: {}: {}", path, py_repr(&all.join(" ")), tail), after));
                    return;
                }
            }
        };
        let want = |ok: bool, t: &str| if ok { None } else { Some(t.to_string()) };
        check("inlinelog", false, &|f| want(f.len() == 1, "want `inlinelog FUNC`"));
        check("swap", false, &|f| want(f.len() == 2 && num.is_match(&f[1]), "want `swap FUNC K` (K: the function's K-th operand sort)"));
        check("sswap", false, &|f| want(f.len() == 3, "want `sswap FUNC A B` (A and B trade slots)"));
        check("dest", false, &|f| want(f.len() == 3 && num.is_match(&f[1]) && (f[2] == "1" || f[2] == "2"), "want `dest FUNC K N` (K: the function's K-th two-address candidate, N 1|2 the source that becomes the destination; `--force dest:list` lists them)"));
        check("pad", false, &|f| want(f.len() == 3 && snum.is_match(&f[1]) && num.is_match(&f[2]), "want `pad FUNC OFF N` (test only: a hole of N bytes below offset OFF)"));
        check("spill", false, &|f| want(f.len() == 2, "want `spill FUNC VAR[#k]`"));
        check("unspill", false, &|f| want(f.len() == 2, "want `unspill FUNC VAR[#k]`"));
        check("riscify", false, &|f| want(f.len() == 3 && num.is_match(&f[1]) && f[1].bytes().any(|c| c != b'0') && ["eax", "ecx", "edx", "ebx", "ebp", "esi", "edi", "none"].contains(&f[2].as_str()), "want `riscify FUNC K REG|none` (cl 13.10: the K-th GetReg call)"));
        check("prio", false, &|f| want(f.len() == 3 && prio.is_match(&f[2]), "want `prio FUNC VAR[#k] first|last|before:OTHER[#k]|after:OTHER[#k]|N`"));
        check("fpreg", false, &|f| want(f.len() == 3 && (f[2] == "st" || f[2] == "mem"), "want `fpreg FUNC VAR[#k] st|mem`"));
        check("corder", false, &|f| want(f.len() >= 2 && corder.is_match(&f[1..].join(" ")), "want `corder FUNC VAR < VAR [< ..]`"));
        check("cwidth", false, &|f| want(f.len() == 3 && num.is_match(&f[2]), "want `cwidth FUNC VAR N`"));
        check("csplit", false, &|f| want(f.len() == 2, "want `csplit FUNC VAR` (VAR opens a colour of its own)"));
        check("cjoin", false, &|f| want(f.len() == 3, "want `cjoin FUNC A B` (A and B share a colour)"));
        for k in &flow {
            let k = *k;
            let no_on = inp["flow_no_on"].get(k).and_then(|x| x.as_str());
            check(k, true, &|f| {
                if f.len() == 3 && f[2] == "on" {
                    if let Some(why) = no_on {
                        return Some(format!("refused: {}", why));
                    }
                }
                let two = k == "tailmerge" || k == "codemotion";
                if f.len() != 3 || !site.is_match(&f[1]) || !(f[2] == "on" || f[2] == "off") || (f[2] == "on" && !two) || (k == "tailmerge" && !f[1].contains(',')) {
                    return Some(format!("want `{} FUNC {} {}` (docs/c2/c2force.md \"Flow\")", k,
                        if k == "tailmerge" { "L<a>,L<b>[#k]" } else if k == "headmerge" { "L<a>[,L<b>][#k]" } else { "L<a>[#k]" }, if two { "on|off" } else { "off" }));
                }
                None
            });
        }
        check("slot", true, &|f| want(f.len() == 3 && slot.is_match(&f[2]), "want `slot FUNC VAR OFF` (x64: OFF pI for home I)"));
    }
    Ok(serde_json::json!({"out": out, "order": order, "exit": exit.as_ref().map(|e| e.0.clone()), "after_frame": exit.as_ref().map_or(false, |e| e.1)}))
}

/// wants_of / kseg_of (tools/c2force.py): regmap's votes turned into the reg derive's wants.
/// IN {rows: [{var, cls, have: [[register, n]], votes: bool, where: [[from, to]], agree: n}] in regmap's order,
/// mixed: [k<value>] | absent} -> {out, wseg, agree, voted} or, with mixed, {kseg: [[base, stretch, from, to, n]]}
fn wants_of(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let name = |v: &str| -> String {
        if let Some(t) = v.strip_prefix('_') {
            return t.to_string();
        }
        match v.strip_prefix('s') {
            Some(d) if !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) => format!("local{}", d),
            _ => v.to_string(),
        }
    };
    let rows = inp["rows"].as_array().ok_or("rows")?;
    // Counter((from, to)) in first-seen order
    let bad_of = |r: &serde_json::Value| -> Vec<(String, String, i64)> {
        let mut bad: Vec<(String, String, i64)> = vec![];
        for w in r["where"].as_array().into_iter().flatten() {
            let (a, b) = (w[0].as_str().unwrap_or("").to_string(), w[1].as_str().unwrap_or("").to_string());
            match bad.iter_mut().find(|e| e.0 == a && e.1 == b) {
                Some(e) => e.2 += 1,
                None => bad.push((a, b, 1)),
            }
        }
        bad
    };
    if let Some(mixed) = inp["mixed"].as_array() {
        let mut kseg = vec![];
        for r in rows {
            let (var, cls) = (r["var"].as_str().ok_or("var")?, r["cls"].as_str().unwrap_or(""));
            let Some((base, tail)) = var.split_once('@') else { continue };
            if cls != "int" || !mixed.iter().any(|m| m.as_str() == Some(base)) {
                continue;
            }
            let bad = bad_of(r);
            if bad.len() == 1 && bad[0].2 >= r["agree"].as_i64().ok_or("agree")? {
                let t = tail.trim();
                let st: i64 = t.parse().map_err(|_| format!("{}: not a stretch number", var))?;
                kseg.push(json!([base, st, bad[0].0, bad[0].1, bad[0].2]));
            }
        }
        return Ok(json!({"kseg": kseg}));
    }
    let (mut out, mut wseg, mut agree, mut voted) = (vec![], vec![], vec![], vec![]);
    let cls_ok = |r: &serde_json::Value| matches!(r["cls"].as_str(), Some("int") | Some("xmm"));
    let have = |r: &serde_json::Value| -> Vec<(String, i64)> {
        r["have"].as_array().into_iter().flatten().map(|h| (h[0].as_str().unwrap_or("").to_string(), h[1].as_i64().unwrap_or(0))).collect()
    };
    for r in rows {
        let votes = r["votes"].as_bool().unwrap_or(false);
        let n = name(r["var"].as_str().ok_or("var")?);
        if votes {
            voted.push(n.clone());
        }
        let h = have(r);
        if cls_ok(r) && votes && r["where"].as_array().map_or(true, |w| w.is_empty()) && h.len() == 1 {
            agree.push(json!([n, h[0].0]));
        }
    }
    let mut order: Vec<&serde_json::Value> = rows.iter().collect();
    order.sort_by_key(|r| -have(r).iter().map(|x| x.1).sum::<i64>());
    for r in order {
        if !cls_ok(r) || !r["votes"].as_bool().unwrap_or(false) {
            continue;
        }
        let bad = bad_of(r);
        if bad.is_empty() {
            continue;
        }
        let n = name(r["var"].as_str().ok_or("var")?);
        let total: i64 = bad.iter().map(|x| x.2).sum();
        if bad.len() == 1 && total >= r["agree"].as_i64().ok_or("agree")? {
            let note = if have(r).len() == 1 { String::new() } else { format!("only where it has {}", bad[0].0) };
            out.push(json!([n, bad[0].1, note, bad[0].0]));
        } else {
            let mut top: Vec<&(String, String, i64)> = bad.iter().collect();
            top.sort_by_key(|x| -x.2);
            let t: Vec<String> = top.iter().take(3).map(|x| format!("{}->{}:{}", x.0, x.1, x.2)).collect();
            out.push(json!([n, null, format!("mixed votes ({}): not derived", t.join(" ")), null]));
            if r["cls"] == "int" {
                let mut w: Vec<(String, i64)> = vec![];
                for b in &bad {
                    match w.iter_mut().find(|e| e.0 == b.1) {
                        Some(e) => e.1 = b.2,
                        None => w.push((b.1.clone(), b.2)),
                    }
                }
                wseg.push(json!([n, w]));
            }
        }
    }
    Ok(json!({"out": out, "wseg": wseg, "agree": agree, "voted": voted}))
}

/// flow_dist (tools/c2force.py): per candidate the distance from its sites to the nearest differing instruction.
/// IN {sites: [[site]], lines: [source line | null], base, kidx: [key index | null], bad: [sorted]} -> [distance | null]
fn flow_dist(inp: &serde_json::Value) -> Result<serde_json::Value, String> {
    let ints = |k: &str| -> Result<Vec<Option<i64>>, String> {
        inp[k].as_array().ok_or(k.to_string())?.iter().map(|x| if x.is_null() { Ok(None) } else { x.as_i64().map(Some).ok_or(k.to_string()) }).collect()
    };
    let (lines, kidx) = (ints("lines")?, ints("kidx")?);
    let bad: Vec<i64> = ints("bad")?.into_iter().flatten().collect();
    let base = inp["base"].as_i64().ok_or("base")?;
    let have: std::collections::BTreeSet<i64> = lines.iter().flatten().cloned().collect();
    let num = regex::Regex::new(r"[0-9]+").unwrap();
    let mut out: Vec<Option<i64>> = vec![];
    for c in inp["sites"].as_array().ok_or("sites")? {
        let mut best: Option<i64> = None;
        for site in c.as_array().ok_or("site")? {
            let site = site.as_str().ok_or("site")?;
            for n in num.find_iter(site.split('#').next().unwrap_or("")) {
                let want = base + n.as_str().parse::<i64>().map_err(|e| e.to_string())?;
                // the first of the nearest lines, in ascending order, as min() over the sorted list takes it
                let Some(near) = have.iter().min_by_key(|x| (*x - want).abs()) else { continue };
                for (i, l) in lines.iter().enumerate() {
                    let Some(k) = (if *l == Some(*near) { *kidx.get(i).ok_or("kidx")? } else { None }) else { continue };
                    let q = bad.partition_point(|b| *b < k);
                    let d = [q.checked_sub(1), Some(q)].into_iter().flatten().filter_map(|j| bad.get(j)).map(|b| (b - k).abs()).min().ok_or("no differing instruction")?;
                    best = Some(best.map_or(d, |b| b.min(d)));
                }
            }
        }
        out.push(best);
    }
    Ok(serde_json::json!(out))
}
