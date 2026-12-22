//! `c2scope inlinefind-dump`: what the engine computes, as text, for tests/inlinefind_rs_diff.py to hold against the
//! Python. Not a user's command.
//!
//!   algebra FILE      a JSON list of constructor calls -> per line: the expression, its width, its order against the
//!                     one before
//!   image IMAGE LIST [--every N] [--ins]    per function of the list (each N-th): VA, Slim, features (tab-separated;
//!                     --ins: its instructions too); `-` for one that is not analysed
//!   floats FILE       the file's bytes as floats, then as doubles
//!   bytes FILE x86|x64        the instructions of a file of code at 0
//!   object FILE       per function: name, instructions, Slim, features, Slim with the calls spliced, spliced names
//!   index IMAGE LIST DIR      make or load the index file: its size, and its tables as JSON
use crate::code::{decode, image_insns, splice, Insns, Obj, Op};
use crate::expr::{json_text, Arena, Arg, Id, Key};
use crate::flow::{analyse, pool, Callee};
use crate::image::Img;
use crate::index::{features, read_rows, FKey, Feature, Index};
use crate::slim::{Arch, Slim};
use crate::sym::Sym;
use rayon::prelude::*;
use serde_json::Value;
use std::collections::HashMap;
use std::io::Write;

pub fn run(args: Vec<String>) -> i32 {
    let a: Vec<&str> = args.iter().map(|x| x.as_str()).collect();
    let r = match a.as_slice() {
        ["algebra", f] => algebra(f),
        ["find", f] => crate::replay::find(f),
        ["image", image, list, rest @ ..] => {
            let every = rest.iter().position(|x| *x == "--every").and_then(|n| rest.get(n + 1)).and_then(|n| n.parse().ok());
            image_dump(image, list, every.unwrap_or(1), rest.contains(&"--ins"))
        }
        ["floats", f] => std::fs::read(f).map_err(|e| format!("{}: {}", f, e)).map(|b| {
            for c in b.chunks_exact(4) {
                println!("{}", crate::expr::float_repr(f32::from_le_bytes([c[0], c[1], c[2], c[3]]) as f64));
            }
            for c in b.chunks_exact(8) {
                println!("{}", crate::expr::float_repr(f64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])));
            }
        }),
        ["bytes", f, arch] => std::fs::read(f).map_err(|e| format!("{}: {}", f, e)).map(|b| {
            let ar = &mut Arena::new();
            let arch = if *arch == "x64" { Arch::X64 } else { Arch::X86 };
            let ins = decode(ar, &b, 0, arch, &HashMap::new());
            println!("{}", ins_json(ar, &ins));
        }),
        ["object", f] => pool(1).and_then(|p| p.install(|| object(f))),
        ["index", image, list, dir] => index(image, list, dir),
        _ => Err("usage: c2scope inlinefind-dump algebra FILE | floats FILE | bytes FILE ARCH | image IMAGE LIST [--every N] [--ins] | object FILE | index IMAGE LIST DIR".into()),
    };
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("inlinefind-dump: {}", e);
            2
        }
    }
}

fn algebra(path: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
    let steps: Vec<Vec<Value>> = serde_json::from_str(&text).map_err(|e| format!("{}: {}", path, e))?;
    let mut ar = Arena::new();
    let mut ids: Vec<Id> = vec![];
    let mut out = String::new();
    for (n, st) in steps.iter().enumerate() {
        let e = step(&mut ar, &ids, st).ok_or_else(|| format!("{}: step {} {:?}", path, n, st))?;
        let last = ids.last().copied().unwrap_or(e);
        out.push_str(&format!("{}\t{}\t{}\t{}\n", ar.json(e), ar.repr(e), ar.width(e), ar.shape_cmp(e, last) as i32));
        ids.push(e);
    }
    print!("{}", out);
    Ok(())
}

fn step(ar: &mut Arena, ids: &[Id], st: &[Value]) -> Option<Id> {
    let int = |n: usize| st.get(n).and_then(|v| v.as_i64());
    let text = |n: usize| st.get(n).and_then(|v| v.as_str()).map(Sym::new);
    let id = |n: usize| int(n).and_then(|k| ids.get(k as usize)).copied();
    Some(match st.first()?.as_str()? {
        "c" => ar.c(int(1)? as u32),
        "k" => ar.k(text(1)?),
        "a" => ar.atom(text(1)?, Key::Str(text(2)?)),
        "slot" => ar.atom(text(1)?, Key::Slot(int(2)?)),
        "ld" => ar.ld(int(1)? as u16, id(2)?),
        "add" => ar.add(id(1)?, id(2)?),
        "scale" => ar.scale(id(1)?, int(2)? as u32),
        "neg" => ar.neg(id(1)?),
        "low" => ar.low(id(1)?, int(2)? as u32),
        "narrow" => ar.narrow(id(1)?, int(2)? as u16),
        "cond" => ar.canon_cond(text(1)?, id(2)?, id(3)?),
        "negate" => ar.negate(id(1)?),
        "op" => {
            let a = st
                .get(2)?
                .as_array()?
                .iter()
                .map(|v| match v {
                    Value::String(t) => Some(Arg::S(Sym::new(t))),
                    Value::Array(e) => ids.get(e.first()?.as_i64()? as usize).map(|e| Arg::E(*e)),
                    _ => v.as_i64().map(Arg::I),
                })
                .collect::<Option<Vec<_>>>()?;
            ar.op(text(1)?, &a)
        }
        _ => return None,
    })
}

fn ins_json(ar: &Arena, ins: &Insns) -> String {
    let mut o = String::from("[");
    let text = |t: Option<Sym>, o: &mut String| match t {
        Some(t) => json_text(t.as_str(), o),
        None => o.push_str("null"),
    };
    for i in ins.iter() {
        if o.len() > 1 {
            o.push(',');
        }
        o.push_str(&format!("[{},{},", i.addr, i.size));
        json_text(i.mn.as_str(), &mut o);
        o.push_str(",[");
        for (n, p) in i.ops.iter().enumerate() {
            o.push_str(if n > 0 { ",[" } else { "[" });
            match p {
                Op::R(r, b, h) => {
                    o.push_str("\"r\",");
                    text(Some(*r), &mut o);
                    o.push_str(&format!(",{},{}", b, h));
                }
                Op::I(k) => {
                    o.push_str("\"i\",");
                    match k {
                        Some(k) => ar.write_json(*k, &mut o),
                        None => o.push_str("null"),
                    }
                }
                Op::M(m) => {
                    o.push_str("\"m\",");
                    text(m.base, &mut o);
                    o.push(',');
                    text(m.index, &mut o);
                    o.push_str(&format!(",{},", m.scale));
                    ar.write_json(m.disp, &mut o);
                    o.push_str(&format!(",{},", m.bits));
                    text(m.seg, &mut o);
                }
                Op::F(k) => o.push_str(&format!("\"f\",{}", k)),
                Op::X(r) => {
                    o.push_str("\"x\",");
                    text(Some(*r), &mut o);
                }
                Op::O(r) => {
                    o.push_str("\"o\",");
                    text(Some(*r), &mut o);
                }
            }
            o.push(']');
        }
        o.push_str("],");
        match &i.table {
            Some(t) if !t.is_empty() => o.push_str(&format!("{:?}", t).replace(' ', "")),
            _ => o.push_str("null"),
        }
        o.push(']');
    }
    o.push(']');
    o
}

fn feature_json(x: &Feature) -> String {
    let mut o = format!("[\"{}\",", x.ctx.name());
    match x.k {
        FKey::I(k) => o.push_str(&k.to_string()),
        FKey::S(t) => json_text(t.as_str(), &mut o),
    }
    o.push(']');
    o
}

fn features_json(ar: &Arena, f: &Slim) -> String {
    let all = f.blocks.iter().flat_map(|b| features(ar, &b.events, &b.vals, &b.term));
    let mut all: Vec<String> = all.map(|x| feature_json(&x)).collect();
    all.sort_unstable();
    format!("[{}]", all.join(","))
}

fn image_dump(image: &str, list: &str, every: usize, with_ins: bool) -> Result<(), String> {
    let img = Img::open(image)?;
    let text = std::fs::read(list).map_err(|e| format!("{}: {}", list, e))?;
    let rows: Vec<(u32, u32)> = read_rows(&String::from_utf8_lossy(&text))?
        .into_iter()
        .map(|r| (r.0 as u32, r.1))
        .filter(|r| img.is_code(r.0))
        .collect();
    let few: Vec<(u32, u32)> = rows.iter().step_by(every.max(1)).copied().collect();
    pool(4)?.install(|| {
        let pop: HashMap<u32, i64> = rows
            .par_iter()
            .filter_map(|(va, size)| {
                let ar = &mut Arena::new();
                image_insns(ar, &img, *va, *size).pops(ar).map(|n| (*va, n))
            })
            .collect();
        let pops = |c: Callee| match c {
            Callee::Va(v) => pop.get(&v).copied(),
            _ => None,
        };
        let mut out = std::io::BufWriter::new(std::io::stdout().lock());
        for part in few.chunks(512) {
            let lines: Vec<String> = part
                .par_iter()
                .with_max_len(8)
                .map(|(va, size)| {
                    let ar = &mut Arena::new();
                    let ins = image_insns(ar, &img, *va, *size);
                    let (slim, feats) = match analyse(ar, &ins, *va, img.arch, Some(&img), &pops, &HashMap::new()) {
                        Some(f) => {
                            let f = f.slim(*size);
                            (f.json(ar), features_json(ar, &f))
                        }
                        None => ("-".into(), "-".into()),
                    };
                    let tail = if with_ins { format!("\t{}", ins_json(ar, &ins)) } else { String::new() };
                    format!("{}\t{}\t{}{}\n", va, slim, feats, tail)
                })
                .collect();
            for l in lines {
                out.write_all(l.as_bytes()).map_err(|e| e.to_string())?;
            }
        }
        out.flush().map_err(|e| e.to_string())
    })
}

fn object(path: &str) -> Result<(), String> {
    let o = Obj::open(path)?;
    let ar = &mut Arena::new();
    let mut code: HashMap<Sym, (Insns, u32)> = HashMap::new();
    for f in &o.fns {
        if let Some(i) = o.insns(ar, f.0) {
            code.insert(f.0, (i, f.3));
        }
    }
    let pop: HashMap<Sym, i64> = code.iter().filter_map(|(n, (i, _))| i.pops(ar).map(|p| (*n, p))).collect();
    let pops = |c: Callee| match c {
        Callee::Name(n) => pop.get(&n).copied(),
        _ => None,
    };
    for (n, _, _, size) in &o.fns {
        let Some((ins, _)) = code.get(n) else { continue };
        let mut line = vec![];
        let mut name = String::new();
        json_text(n.as_str(), &mut name);
        line.push(name);
        line.push(ins_json(ar, ins));
        let raw = analyse(ar, ins, 0, o.arch, None, &pops, &o.data).map(|f| f.slim(*size));
        line.push(raw.as_ref().map_or("-".into(), |f| f.json(ar)));
        line.push(raw.as_ref().map_or("-".into(), |f| features_json(ar, f)));
        let small = |t: Sym| code.get(&t).is_some_and(|c| c.1 <= 300);
        let (all, used) = splice(ar, &|t| code.get(&t).map(|c| &c.0), *n, &small, 5, 3000);
        let whole = analyse(ar, &all, 0, o.arch, None, &pops, &o.data).map(|f| f.slim(*size));
        line.push(whole.as_ref().map_or("-".into(), |f| f.json(ar)));
        let mut t = String::from("[");
        for (k, u) in used.iter().enumerate() {
            if k > 0 {
                t.push(',');
            }
            json_text(u.as_str(), &mut t);
        }
        line.push(t + "]");
        println!("{}", line.join("\t"));
    }
    Ok(())
}

fn index(image: &str, list: &str, dir: &str) -> Result<(), String> {
    let ix = pool(4)?.install(|| Index::open(image, list, std::path::Path::new(dir), false))?;
    let t = &ix.tables;
    let mut count: Vec<String> = t.stats.count.iter().map(|(x, n)| format!("[{},{}]", feature_json(x), n)).collect();
    count.sort_unstable();
    let bits: Vec<String> = {
        let mut v: Vec<_> = t.stats.count.keys().map(|x| (feature_json(x), ix.bits(x.ctx, x.k))).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.iter().map(|x| crate::expr::float_repr(x.1)).collect()
    };
    let mut pop: Vec<_> = t.pop.iter().map(|(a, b)| (*a, *b)).collect();
    pop.sort_unstable();
    let pop: Vec<String> = pop.iter().map(|(a, b)| format!("[{},{}]", a, b)).collect();
    let mut feat = vec![];
    for r in &ix.rows {
        let Some(fs) = ix.feat(r.va) else { continue };
        let mut fs: Vec<String> = fs.iter().map(feature_json).collect();
        fs.sort_unstable();
        // the function read back from the file has the features the tables were made from
        let ar = &mut Arena::new();
        let f = ix.slim(r.va, ar).ok_or_else(|| format!("{:x}: not readable", r.va))?;
        let mut again: Vec<Feature> = f.blocks.iter().flat_map(|b| features(ar, &b.events, &b.vals, &b.term)).collect();
        again.retain(|x| x.ctx != crate::index::Ctx::Op);
        again.sort_unstable();
        again.dedup();
        if Some(&again[..]) != ix.feat(r.va) {
            return Err(format!("{:x}: its features changed on the way through the file", r.va));
        }
        feat.push(format!("[{},[{}]]", r.va, fs.join(",")));
    }
    let size = std::fs::metadata(&ix.path).map_or(0, |m| m.len());
    eprintln!("{} functions, {} bytes in {}", ix.len(), size, ix.path.display());
    println!("{{\"pop\":[{}],\"count\":[{}],\"bits\":[{}],\"feat\":[{}]}}", pop.join(","), count.join(","), bits.join(","), feat.join(","));
    Ok(())
}
