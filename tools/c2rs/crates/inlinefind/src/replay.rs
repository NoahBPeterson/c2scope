//! `c2scope inlinefind-dump find FILE`: the search on functions and candidates that Python wrote as JSON
//! (tests/inlinefind_rs_diff.py), its hits printed for comparison.
use crate::candidates::{make, Collector, Raw};
use crate::expr::{Arena, Arg, Id, Key};
use crate::index::{features, Ctx, FKey, Feature, Stats};
use crate::pattern::{Item, Names, Source};
use crate::search::{Candidates, Image, Limits, Matcher, Target};
use crate::slim::{Arch, Block, Event, Place, Slim, Term, Val};
use crate::sym::Sym;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::BufRead;

struct Flat {
    parts: Vec<(u32, u32, Vec<u8>)>,
    base: u32,
    end: u32,
}

impl Image for Flat {
    fn inside(&self, va: u32) -> bool {
        self.base <= va && va < self.end
    }
    fn read(&self, va: u32, n: usize) -> Vec<u8> {
        for (lo, hi, raw) in &self.parts {
            if *lo <= va && va < *hi {
                let n = n.min((hi - va) as usize);
                let at = (va - lo) as usize;
                let mut out: Vec<u8> = raw.iter().skip(at).take(n).copied().collect();
                out.resize(n, 0);
                return out;
            }
        }
        vec![]
    }
}

fn int(v: &Value) -> Option<i64> {
    v.as_i64()
}

fn key(v: &Value) -> Option<Key> {
    Some(match v {
        Value::Null => Key::None,
        Value::Number(_) => Key::Int(int(v)?),
        Value::String(t) => Key::Str(Sym::new(t)),
        Value::Array(a) => match a.as_slice() {
            [Value::String(t), k] if t == "s" => Key::Slot(int(k)?),
            [at, Value::Number(k)] => Key::AtInt(int(at)? as u32, k.as_i64()?),
            [at, Value::String(t)] => Key::AtStr(int(at)? as u32, Sym::new(t)),
            [at, Value::Array(k)] => match k.as_slice() {
                [Value::String(t), k] if t == "s" => Key::AtSlot(int(at)? as u32, int(k)?),
                [_, k] => Key::AtSt(int(at)? as u32, int(k)? as u32),
                _ => return None,
            },
            _ => return None,
        },
        _ => return None,
    })
}

pub fn expr(ar: &mut Arena, v: &Value) -> Option<Id> {
    let a = v.as_array()?;
    let text = |n: usize| a.get(n).and_then(|x| x.as_str()).map(Sym::new);
    Some(match a.first()?.as_str()? {
        "c" => ar.c(int(a.get(1)?)? as u32),
        "k" => ar.k(text(1)?),
        "a" => {
            let k = key(a.get(2)?)?;
            ar.atom(text(1)?, k)
        }
        "sum" => {
            let mut t = vec![];
            for x in a.get(2)?.as_array()? {
                let x = x.as_array()?;
                t.push((int(x.first()?)? as u32, expr(ar, x.get(1)?)?));
            }
            ar.raw_sum(int(a.get(1)?)? as u32, &t)
        }
        "ld" => {
            let x = expr(ar, a.get(2)?)?;
            ar.ld(int(a.get(1)?)? as u16, x)
        }
        "op" => {
            let x = args(ar, a.get(2..)?)?;
            ar.raw_op(text(1)?, &x)
        }
        "cond" => {
            let x = args(ar, a.get(3..)?)?;
            ar.raw_cond(text(1)?, text(2)?, &x)
        }
        _ => return None,
    })
}

fn args(ar: &mut Arena, a: &[Value]) -> Option<Vec<Arg>> {
    a.iter()
        .map(|x| {
            Some(match x {
                Value::Array(_) => Arg::E(expr(ar, x)?),
                Value::String(t) => Arg::S(Sym::new(t)),
                _ => Arg::I(int(x)?),
            })
        })
        .collect()
}

pub fn slim(ar: &mut Arena, v: &Value) -> Option<Slim> {
    let u = |v: &Value| int(v).map(|x| x as u32);
    let mut big = vec![];
    for e in v.get("big")?.as_array()? {
        big.push(expr(ar, e)?);
    }
    let mut blocks = vec![];
    for b in v.get("blocks")?.as_array()? {
        let [start, ev, vs, t, pr, stop, last] = b.as_array()?.as_slice() else { return None };
        let mut events = vec![];
        for e in ev.as_array()? {
            let e = e.as_array()?;
            let at = u(e.last()?)?;
            events.push(match e.first()?.as_str()? {
                "st" => Event::St { bits: int(&e[1])? as u16, a: expr(ar, &e[2])?, v: expr(ar, &e[3])?, at },
                "call" => {
                    let args = e[3].as_array()?.iter().map(|x| expr(ar, x)).collect::<Option<_>>()?;
                    Event::Call { target: expr(ar, &e[1])?, this: expr(ar, &e[2])?, args, at }
                }
                _ => Event::Rep {
                    kind: Sym::new(e[1].as_str()?),
                    count: expr(ar, &e[2])?,
                    src: expr(ar, &e[3])?,
                    dst: expr(ar, &e[4])?,
                    at,
                },
            });
        }
        let mut vals = vec![];
        for x in vs.as_array()? {
            let x = x.as_array()?;
            let place = match x.get(2)? {
                Value::Null => Place::None,
                Value::String(t) => Place::Reg(Sym::new(t)),
                Value::Array(a) => Place::Slot(int(a.get(1)?)?),
                _ => return None,
            };
            vals.push(Val { v: expr(ar, &x[0])?, at: u(&x[1])?, place });
        }
        let t = t.as_array()?;
        let term = match t.first()?.as_str()? {
            "cond" => Term::Cond { c: expr(ar, &t[1])?, taken: u(&t[2]), other: u(&t[3])?, at: u(&t[4])? },
            "jmp" => Term::Jmp(u(&t[1])?),
            "switch" => {
                let targets = t[2].as_array()?.iter().map(u).collect::<Option<_>>()?;
                Term::Switch { x: expr(ar, &t[1])?, targets, at: u(&t[3])? }
            }
            "ret" => {
                let st = if t[2].is_null() { None } else { Some(expr(ar, &t[2])?) };
                Term::Ret { v: expr(ar, &t[1])?, st, at: u(&t[3])? }
            }
            _ => Term::End,
        };
        let preds = pr.as_array()?.iter().map(u).collect::<Option<_>>()?;
        blocks.push(Block { start: u(start)?, events, vals, term, preds, stop: u(stop)?, last: u(last)? });
    }
    let arch = if v.get("arch")?.as_str()? == "x64" { Arch::X64 } else { Arch::X86 };
    Some(Slim::new(u(v.get("entry")?)?, arch, u(v.get("size")?)?, big, blocks, v.get("balanced")?.as_bool()?))
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2).filter_map(|n| u8::from_str_radix(hex.get(2 * n..2 * n + 2)?, 16).ok()).collect()
}

/// The features Index.feat keeps of a function.
pub fn feats(ar: &Arena, f: &Slim) -> HashSet<Feature> {
    f.blocks.iter().flat_map(|b| features(ar, &b.events, &b.vals, &b.term)).filter(|x| x.ctx != Ctx::Op).collect()
}

pub fn find(path: &str) -> Result<(), String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut lines = std::io::BufReader::new(file).lines();
    let mut next = || -> Option<Value> { serde_json::from_str(&lines.next()?.ok()?).ok() };
    let head = next().ok_or("no head")?;
    (|| {
        let mut stats = Stats::default();
        for x in head.get("count")?.as_array()? {
            let ctx = *Ctx::ALL.iter().find(|c| Some(c.name()) == x[0].as_str())?;
            let k = match &x[1] {
                Value::String(t) => FKey::S(Sym::new(t)),
                v => FKey::I(int(v)? as u32),
            };
            stats.count.insert(Feature { ctx, k }, int(&x[2])? as u32);
        }
        stats.sum();
        let names: Names = head.get("names")?.as_object()?.iter().map(|(k, v)| (Sym::new(k), int(v).unwrap_or(0) as u32)).collect();
        let data: HashMap<Sym, Vec<u8>> =
            head.get("data")?.as_object()?.iter().map(|(k, v)| (Sym::new(k), bytes(v.as_str().unwrap_or("")))).collect();
        let mut img = Flat { parts: vec![], base: int(&head["base"])? as u32, end: int(&head["end"])? as u32 };
        for p in head.get("parts")?.as_array()? {
            img.parts.push((int(&p[0])? as u32, int(&p[1])? as u32, bytes(p[2].as_str()?)));
        }
        let mut ar = Arena::new();
        let mut m = Matcher::new(&stats, if img.parts.is_empty() { None } else { Some(&img) }, &names, &data);
        let (mut col, mut own) = (Collector::default(), Arena::new());
        let mut line = next();
        while let Some(v) = line.take_if(|v| v.get("src").is_some()) {
            own.reset();
            let raw = slim(&mut own, &v["slim"])?;
            let src = if v["src"] == "image" { Source::Image } else { Source::Project };
            let spliced = v["spliced"].as_array()?.iter().filter_map(|x| x.as_str()).map(Sym::new).collect();
            let va = int(&v["va"]).map(|x| x as u32);
            let r = Raw { src, name: Sym::new(v["name"].as_str()?), va, size: int(&v["size"])? as u32, slim: raw, spliced };
            let made = make(&mut own, &mut m, &names, r);
            col.take(&mut ar, &own, vec![made]);
            line = next();
        }
        let (seen, generic) = col.counts();
        println!("candidates {} {} {}", col.list.len(), seen, generic);
        for h in &col.list {
            println!("H {} {} {} {} {}", h.name, h.whole + 0.0, h.fbits + 0.0, h.solid + 0.0, h.same.len());
        }
        let cand = Candidates::new(col.list, &stats);
        let base = std::sync::Arc::new(ar);
        let mut ar = Arena::over(base);
        while let Some(v) = line {
            ar.reset();
            let f = slim(&mut ar, &v["slim"])?;
            let fs = feats(&ar, &f);
            let va = int(&v["va"]).map(|x| x as u32);
            let name = v["name"].as_str().filter(|x| !x.is_empty()).map(Sym::new);
            let mut t = Target::new(&f);
            let (hits, stop) = cand.find(&mut ar, &mut m, &mut t, &fs, va, name, None, &Limits::default(), |_, _| false);
            println!("F {} work {} limited {:?} cut {} hits {}", v["name"].as_str()?, m.work, stop.limited, stop.cut_short, hits.len());
            for x in hits {
                let mut at = x.w.at.clone();
                at.sort_unstable();
                let mut s: Vec<String> = x.w.s.b.iter().filter(|b| !ar.repr(b.0).contains("?mem")).map(|b| format!("{}={}", ar.repr(b.0), ar.repr(b.1))).collect();
                s.sort();
                let miss: Vec<String> = x
                    .w
                    .missing
                    .iter()
                    .map(|i| match i {
                        Item::C(b) => format!("c{b}"),
                        Item::E(b, n) => format!("e{b}.{n}"),
                        Item::R(b) => format!("r{b}"),
                    })
                    .collect();
                println!(
                    "  {} {} {} {} {} {} {:?} {} {:?} {}",
                    cand.list[x.h].name,
                    x.second,
                    x.evidence,
                    x.w.bits,
                    x.w.ratio,
                    x.w.total,
                    at,
                    s.join(" "),
                    x.also.iter().map(|n| cand.list[*n].name.as_str()).collect::<Vec<_>>(),
                    miss.join(",")
                );
            }
            line = next();
        }
        Some(())
    })()
    .ok_or_else(|| format!("{path}: not a dump of tests/inlinefind_rs_diff.py"))
}
