//! Searches that ask for forced compiles: the loop runs here, each compile is the caller's (a closure). `minimize` is the x86
//! run's (crates/forcerun); `pair_stage` and `grow64` are tools/c2force.py's x64 searches, their callbacks Python functions
//! (c2scope_py.c2force_pair_stage). An error of a callback, such as the --budget stop, ends the search and is handed back.

use regex::Regex;
use std::sync::OnceLock;

/// --minimize: the line pass and the chain pass, repeated until neither changes anything,
/// at most `passes` times. ok(trial): the trial still gives the match (one forced compile). kept(lines): a state
/// that gives ok() (what a budget stop returns). log(text): the report's lines.
pub fn minimize<E>(
    lines: Vec<String>, passes: usize, ok: &mut dyn FnMut(&[String]) -> Result<bool, E>, log: &mut dyn FnMut(&str) -> Result<(), E>,
    kept: &mut dyn FnMut(&[String]) -> Result<(), E>,
) -> Result<Vec<String>, E> {
    static CH: OnceLock<Regex> = OnceLock::new();
    let ch = CH.get_or_init(|| Regex::new(r"^(order|hold) (\S+) (\d+) (.*)").unwrap());
    let mut lines = lines;
    kept(&lines)?;
    for p in 1..=passes {
        let before = lines.clone();
        // the line pass
        let mut i = 0;
        while i < lines.len() {
            let mut trial = lines.clone();
            let gone = trial.remove(i);
            if ok(&trial)? {
                kept(&trial)?;
                log(&format!("#   not needed: {}", gone))?;
                lines = trial;
            } else {
                i += 1;
            }
        }
        // the chain pass
        for i in 0..lines.len() {
            let x = lines[i].clone();
            let Some(m) = ch.captures(&x) else { continue };
            let mut nodes: Vec<String> = m[4].split('<').map(|y| y.trim().to_string()).collect();
            let mut j = 0;
            while j < nodes.len() && nodes.len() > 2 {
                let mut cut = nodes.clone();
                cut.remove(j);
                let mut trial = lines.clone();
                trial[i] = format!("{} {} {} {}", &m[1], &m[2], &m[3], cut.join(" < "));
                if ok(&trial)? {
                    kept(&trial)?;
                    nodes = cut;
                    lines = trial;
                } else {
                    j += 1;
                }
            }
            if lines[i] != x {
                log(&format!("#   shortened: {} -> {}", x, lines[i]))?;
            }
        }
        if lines == before {
            log(&format!("#   minimize: {} pass(es), the last changed nothing (a fixed point)", p))?;
            return Ok(lines);
        }
    }
    log(&format!("#   minimize: stopped at the cap of {} passes; the last one still changed the set", passes))?;
    Ok(lines)
}

use serde_json::{json, Value};

/// Python's `a < b` for two scores as JSON: numbers, or lists of them compared element by element.
fn key_less(a: &Value, b: &Value) -> bool {
    use std::cmp::Ordering::*;
    fn cmp(a: &Value, b: &Value) -> std::cmp::Ordering {
        match (a.as_array(), b.as_array()) {
            (Some(x), Some(y)) => {
                for (p, q) in x.iter().zip(y) {
                    let c = cmp(p, q);
                    if c != Equal {
                        return c;
                    }
                }
                x.len().cmp(&y.len())
            }
            _ => a.as_f64().unwrap_or(0.0).partial_cmp(&b.as_f64().unwrap_or(0.0)).unwrap_or(Equal),
        }
    }
    cmp(a, b) == Less
}

/// pair_stage (c2force.py): the moves of one search that only help together. Units are numbers into the caller's
/// list; `eq` gives each its equality class, `text` its line. `call` asks Python: trial ([unit] -> null | {id, key
/// | null, fmt}: one forced compile of the kept moves plus these), trial_many ([[unit]] -> [the same]), ok ({id, unit}
/// -> bool: that unit applied in trial id), compat ([a, b] -> bool), out_of_time, say, progress.
/// IN {what, pool: [unit], partners: [[a, b]], eq: [class], text: [line], best: {key, fmt}, cap, jobs, compat: bool}
/// -> {added: [unit], best: trial id | null (the caller's), tried, stop: null | "cap" | "budget", pairs}
pub fn pair_stage<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    use std::collections::HashMap;
    let us = |v: &Value| -> Vec<usize> { v.as_array().map(|a| a.iter().map(|x| x.as_u64().unwrap_or(0) as usize).collect()).unwrap_or_default() };
    let eq = us(&inp["eq"]);
    let text: Vec<&str> = inp["text"].as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("")).collect()).unwrap_or_default();
    let (what, cap, jobs, has_compat) = (inp["what"].as_str().unwrap_or(""), inp["cap"].as_u64().unwrap_or(0) as usize, inp["jobs"].as_u64().unwrap_or(1) as usize, inp["compat"].as_bool().unwrap_or(false));
    let pool = us(&inp["pool"]);
    let same = |a: usize, b: usize| eq[a] == eq[b];
    let mut pairs: Vec<(usize, usize)> = inp["partners"].as_array().map(|a| a.iter().map(|p| (p[0].as_u64().unwrap_or(0) as usize, p[1].as_u64().unwrap_or(0) as usize)).collect()).unwrap_or_default();
    for i in 0..pool.len() {
        for j in i + 1..pool.len() {
            let (a, b) = (pool[i], pool[j]);
            if pairs.iter().any(|&(x, y)| (same(x, a) && same(y, b)) || (same(x, b) && same(y, a))) {
                continue;
            }
            if !has_compat || call("compat", json!([a, b]))?.as_bool().unwrap_or(false) {
                pairs.push((a, b));
            }
        }
    }
    if pairs.is_empty() {
        return Ok(json!({"added": [], "best": null, "tried": 0, "stop": null, "pairs": 0}));
    }
    let (mut added, mut tried, mut stop): (Vec<usize>, usize, Option<&str>) = (vec![], 0usize, None);
    let (mut memo, mut pre): (HashMap<Vec<usize>, Value>, HashMap<Vec<usize>, Value>) = (HashMap::new(), HashMap::new());
    let (mut best_key, mut best_fmt, mut best_id) = (inp["best"]["key"].clone(), inp["best"]["fmt"].as_str().unwrap_or("").to_string(), Value::Null);
    let kk = |l: &[usize]| -> Vec<usize> { l.iter().map(|u| eq[*u]).collect() };

    // -> Err(stop word) | Ok(the trial's answer)
    macro_rules! run {
        ($units:expr) => {{
            let units: Vec<usize> = $units;
            let k = kk(&units);
            if let Some(r) = memo.get(&k) {
                Ok(r.clone())
            } else if tried >= cap {
                Err("cap")
            } else if call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
                Err("budget")
            } else {
                tried += 1;
                call("progress", json!(format!("pair trial {} ({}): {}", tried, what, units[added.len().min(units.len())..].iter().map(|u| text[*u]).collect::<Vec<_>>().join(" + "))))?;
                let r = match pre.remove(&k) { Some(r) => r, None => call("trial", json!(units))? };
                memo.insert(k, r.clone());
                Ok(r)
            }
        }};
    }
    macro_rules! skip {
        ($a:expr, $b:expr) => {{
            let (a, b): (usize, usize) = ($a, $b);
            let mut s = added.iter().any(|x| same(*x, a) || same(*x, b));
            if !s && has_compat {
                'c: for x in &added {
                    for y in [a, b] {
                        if !call("compat", json!([x, y]))?.as_bool().unwrap_or(false) {
                            s = true;
                            break 'c;
                        }
                    }
                }
            }
            s
        }};
    }
    for at in 0..pairs.len() {
        let (a, b) = pairs[at];
        if skip!(a, b) {
            continue;
        }
        let mut units = added.clone();
        units.extend([a, b]);
        if !pre.contains_key(&kk(&units)) && !memo.contains_key(&kk(&units)) && jobs > 1 {
            // the pair trials the loop reaches next, compiled together
            let (mut todo, mut seen): (Vec<Vec<usize>>, Vec<Vec<usize>>) = (vec![], vec![]);
            for &(x, y) in &pairs[at..] {
                if todo.len() >= jobs || tried + todo.len() >= cap {
                    break;
                }
                let mut u = added.clone();
                u.extend([x, y]);
                let k = kk(&u);
                if skip!(x, y) || memo.contains_key(&k) || pre.contains_key(&k) || seen.contains(&k) {
                    continue;
                }
                seen.push(k);
                todo.push(u);
            }
            if todo.len() > 1 && !call("out_of_time", Value::Null)?.as_bool().unwrap_or(false) {
                let rs = call("trial_many", json!(todo))?;
                for (u, r) in todo.iter().zip(rs.as_array().cloned().unwrap_or_default()) {
                    pre.insert(kk(u), r);
                }
            }
        }
        let r = match run!(units.clone()) {
            Err(w) => {
                stop = Some(w);
                break;
            }
            Ok(r) if r.is_null() => {
                stop = Some("cap");
                break;
            }
            Ok(r) => r,
        };
        if r["key"].is_null() || !key_less(&r["key"], &best_key) {
            continue;
        }
        if !(call("ok", json!({"id": r["id"], "unit": a}))?.as_bool().unwrap_or(false) && call("ok", json!({"id": r["id"], "unit": b}))?.as_bool().unwrap_or(false)) {
            continue;
        }
        let (mut keep, mut sc, mut alone) = (vec![a, b], r.clone(), String::new());
        for u in [a, b] {
            let mut one = added.clone();
            one.push(u);
            if let Ok(r1) = run!(one) {
                if !r1.is_null() && !r1["key"].is_null() && !key_less(&sc["key"], &r1["key"]) && call("ok", json!({"id": r1["id"], "unit": u}))?.as_bool().unwrap_or(false) {
                    keep = vec![u];
                    sc = r1;
                    alone = format!(" (of the pair {} + {}, this one alone is as close)", text[a], text[b]);
                    break;
                }
            }
        }
        call("say", json!(format!("# pair kept ({}): {} ({} -> {}){}", what, keep.iter().map(|u| text[*u]).collect::<Vec<_>>().join(" + "), best_fmt, sc["fmt"].as_str().unwrap_or(""), alone)))?;
        added.extend(keep);
        pre.clear();
        best_key = sc["key"].clone();
        best_fmt = sc["fmt"].as_str().unwrap_or("").to_string();
        best_id = sc["id"].clone();
    }
    Ok(json!({"added": added, "best": best_id, "tried": tried, "stop": stop, "pairs": pairs.len()}))
}

/// The greedy loop of the x64 slot and colour searches (search_slots64, search_colours64 in c2force.py): all the
/// candidates not kept at once, then each alone, on top of the kept ones; the closest trial is kept while it gets
/// closer. `call` asks Python: trial ([candidate index] -> null (no compile left, or its frame does not count) or
/// {k: [edits, mapcost, errors], done: bool}), capped (-> bool: the compiles are spent; slots only), step ([index]:
/// a step was kept; slots only).
/// IN {n, k0: [..] | null, done0: bool, slots: bool} -> {cur: [index], moved: bool}
pub fn grow64<E>(inp: &Value, call: &mut dyn FnMut(&str, Value) -> Result<Value, E>) -> Result<Value, E> {
    let key = |v: &Value| -> Vec<f64> { v.as_array().map(|a| a.iter().map(|x| x.as_f64().unwrap_or(0.0)).collect()).unwrap_or_default() };
    let n = inp["n"].as_u64().unwrap_or(0) as usize;
    let slots = inp["slots"].as_bool().unwrap_or(false);
    let mut cm: Option<Vec<f64>> = if inp["k0"].is_null() { None } else { Some(key(&inp["k0"])) };
    let mut done = inp["done0"].as_bool().unwrap_or(false);
    let mut cur: Vec<usize> = vec![];
    let mut moved = false;
    while !(slots && done) {
        let rest: Vec<usize> = (0..n).filter(|x| !cur.contains(x)).collect();
        if rest.is_empty() {
            break;
        }
        let mut trials: Vec<Vec<usize>> = vec![cur.iter().chain(rest.iter()).cloned().collect()];
        trials.extend(rest.iter().map(|x| cur.iter().cloned().chain(std::iter::once(*x)).collect()));
        let mut best: Option<(Vec<usize>, Vec<f64>, bool)> = None;
        for t in trials {
            let r = call("trial", json!(t))?;
            if r.is_null() {
                if slots && call("capped", Value::Null)?.as_bool().unwrap_or(false) {
                    break;
                }
                continue;
            }
            let (k, d) = (key(&r["k"]), r["done"].as_bool().unwrap_or(false));
            if best.as_ref().map_or(true, |b| k < b.1) {
                best = Some((t, k, d));
            }
            if slots && d {
                break;
            }
        }
        let Some(b) = best else { break };
        if cm.as_ref().map_or(false, |c| b.1 >= *c) {
            break;
        }
        cur = b.0;
        cm = Some(b.1);
        done = b.2;
        moved = true;
        if slots {
            call("step", json!(cur))?;
        } else if done {
            break;
        }
    }
    Ok(json!({"cur": cur, "moved": moved}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(lines: &[&str], passes: usize, ok: &dyn Fn(&[String]) -> bool) -> (Vec<String>, String) {
        let mut said = String::new();
        let got = minimize::<()>(lines.iter().map(|x| x.to_string()).collect(), passes, &mut |t| Ok(ok(t)), &mut |s| { said += s; Ok(()) }, &mut |_| Ok(())).unwrap();
        (got, said)
    }

    #[test]
    fn minimized_to_a_fixed_point() {
        // C needs A: one pass keeps A (C was still there), the next takes it out
        let ok = |t: &[String]| !t.iter().any(|x| x == "C") || t.iter().any(|x| x == "A");
        let (one, said) = run(&["A", "B", "C"], 1, &ok);
        assert!(one == ["A"] && said.contains("stopped at the cap of 1 passes"));
        let (all, said) = run(&["A", "B", "C"], 4, &ok);
        assert!(all.is_empty() && said.contains("2 pass(es), the last changed nothing (a fixed point)"));
        // a chain shortened to the nodes needed
        let needs = |t: &[String]| t.iter().any(|x| {
            let n: Vec<&str> = x.strip_prefix("order f 0 ").map(|c| c.split(" < ").collect()).unwrap_or_default();
            n.iter().position(|q| *q == "1").zip(n.iter().position(|q| *q == "3")).is_some_and(|(a, b)| a < b)
        });
        assert_eq!(run(&["order f 0 1 < 2 < 3 < 4", "reg f a esi"], 4, &needs).0, ["order f 0 1 < 3"]);
    }
}
