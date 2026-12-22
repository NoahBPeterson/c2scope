//! `c2scope inlinefind-dump`: what the engine computes, as text, for tests/inlinefind_rs_diff.py to hold against the
//! Python. Not a user's command.
//!
//!   algebra FILE      a JSON list of constructor calls -> per line: the expression, its width, its order against the
//!                     one before
use crate::expr::{Arena, Arg, Id, Key};
use crate::sym::Sym;
use serde_json::Value;

pub fn run(args: Vec<String>) -> i32 {
    let a: Vec<&str> = args.iter().map(|x| x.as_str()).collect();
    let r = match a.as_slice() {
        ["algebra", f] => algebra(f),
        ["find", f] => crate::replay::find(f),
        _ => Err("usage: c2scope inlinefind-dump algebra|find FILE".into()),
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
