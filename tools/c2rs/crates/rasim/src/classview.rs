//! Class views: rasim's models (the priority list, ChoosePhysReg, the decision model) read one register class, class 0,
//! with register numbers below 64.  A target whose other classes go through the same Color (the Xbox 360 builds:
//! class 1 is the float registers fp0 .. fp31, numbers 33 .. 64 in c2's _RegName) is checked class by class: the
//! snapshot is rewritten so that class 1 is class 0 (and class 0 class 1), its registers are renumbered 1 .. 32 and
//! named fp0 .. fp31, and the same checks run on that view.  Docs: docs/c2/port-x360-6251.md 5.3.

use serde_json::{Map, Value};

/// The other classes of a snapshot worth a view: (class, label) for every class of `regorder` other than 0 whose
/// pops exist and whose register numbers lie above class 0's.
pub fn classes(text: &str) -> Vec<(i64, &'static str)> {
    let v: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return vec![],
    };
    let Some(ord) = v.get("regorder").and_then(|o| o.as_object()) else { return vec![] };
    let pops = v.get("pops").and_then(|p| p.as_array()).cloned().unwrap_or_default();
    let mut out = vec![];
    for (k, o) in ord {
        let Ok(c) = k.parse::<i64>() else { continue };
        if c == 0 || o.as_array().map_or(true, |a| a.is_empty()) {
            continue;
        }
        if pops.iter().any(|p| p.get("cls").and_then(|x| x.as_i64()) == Some(c)) {
            out.push((c, if c == 1 { "float" } else { "other" }));
        }
    }
    out
}

/// The snapshot as class `cls` seen as class 0 (None when the snapshot has no such class).
pub fn view(text: &str, cls: i64) -> Option<String> {
    let mut v: Value = serde_json::from_str(text).ok()?;
    let ord: Vec<u64> = v.get("regorder")?.get(cls.to_string())?.as_array()?.iter().filter_map(|x| x.as_u64()).collect();
    let lo = *ord.iter().min()?;
    let hi = *ord.iter().max()?;
    let off = lo - 1;
    if hi - off > 63 {
        return None;
    }
    let names: Map<String, Value> = v.get("regnames")?.as_object()?.clone();
    let mut nn = Map::new();
    for (k, n) in &names {
        if let Ok(r) = k.parse::<u64>() {
            if r > off && r <= hi {
                nn.insert((r - off).to_string(), n.clone());
            }
        }
    }
    let o = v.as_object_mut()?;
    o.insert("regnames".into(), Value::Object(nn));
    let mut ro = Map::new();
    ro.insert("0".into(), Value::Array(ord.iter().map(|r| Value::from(r - off)).collect()));
    o.insert("regorder".into(), Value::Object(ro));
    let map = |r: u64| if r > off && r <= hi { Some(r - off) } else { None };
    if let Some(Value::Array(c)) = o.get_mut("regclobber") {
        *c = c.iter().filter_map(|x| x.as_u64().and_then(map)).map(Value::from).collect();
    }
    for (k, x) in o.iter_mut() {
        if k != "regnames" && k != "regorder" && k != "regclobber" && k != "il" {
            walk(x, cls, &map);
        }
    }
    serde_json::to_string(&v).ok()
}

/// Swap classes `cls` and 0 in every "cls" field, renumber registers in "avail", "regs", "prefs" and an integer
/// "reg"; numbers of other classes are dropped (a list) or made out of range (999: rasim skips such a register).
fn walk(x: &mut Value, cls: i64, map: &dyn Fn(u64) -> Option<u64>) {
    match x {
        Value::Array(a) => a.iter_mut().for_each(|y| walk(y, cls, map)),
        Value::Object(o) => {
            for (k, y) in o.iter_mut() {
                match k.as_str() {
                    "cls" => {
                        if let Some(c) = y.as_i64() {
                            *y = Value::from(if c == cls { 0 } else if c == 0 { cls } else { c });
                        }
                    }
                    "avail" | "regs" => {
                        if let Value::Array(a) = y {
                            *a = a.iter().filter_map(|r| r.as_u64().and_then(map)).map(Value::from).collect();
                        }
                    }
                    "prefs" => {
                        if let Value::Array(a) = y {
                            *a = a
                                .iter()
                                .filter_map(|p| {
                                    let r = p.get(0)?.as_u64().and_then(map)?;
                                    Some(Value::Array(vec![Value::from(r), p.get(1)?.clone()]))
                                })
                                .collect();
                        }
                    }
                    "reg" if y.is_u64() => {
                        *y = Value::from(y.as_u64().and_then(map).unwrap_or(999));
                    }
                    _ => walk(y, cls, map),
                }
            }
        }
        _ => {}
    }
}
