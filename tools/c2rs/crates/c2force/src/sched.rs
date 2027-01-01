//! The order derive's chain arithmetic (tools/c2force.py "Schedule"): which nodes of a region's wanted order make
//! the `order` chain, what a chain waits on in our DAG, the order closed over those predecessors, the `hold` lines
//! worth a trial. A DAG comes as its predecessor map {lex: [predecessor lex]} (c2force.py dag_preds, each list in
//! the Python set's own order: dag_close breaks ties by it).
//!
//! IN = {"op": ..}:
//!   chain_of {want, lexo} -> [lex]                      chain_runs {ch, bad: [[a, b]]} -> [[lex]]
//!   chain_waits {ch, pred} -> [[lex, [lex]]]            dag_close {want, pred} -> [lex]
//!   dag_after {pred, x} -> [lex] (sorted)
//!   derive_orders {fname, regions: [[region, lexo, want | null, how, pred | null]]}
//!       -> [[fname, region, chain, how, [closed chain, waits] | null]]
//!   hold_pairs {chains: [[func, region, chain, is a hold]], refused: [[chain index, [[a, b, [waits on]]]]],
//!               dags: [[region, pred | null]]} -> [[func, region, [a, b]]]

use crate::directive::OrderLine;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

/// What each node (its lex number) waits on in our DAG.
pub type Pred = HashMap<i64, Vec<i64>>;

fn ints(v: &Value) -> Vec<i64> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_default()
}

fn pred_of(v: &Value) -> Pred {
    v.as_object().map(|m| m.iter().filter_map(|(k, ps)| Some((k.parse().ok()?, ints(ps)))).collect()).unwrap_or_default()
}

pub fn chain_of(want: &[i64], lexo: &[i64]) -> Vec<i64> {
    let mut i = 0;
    while i < want.len() && i < lexo.len() && want[i] == lexo[i] {
        i += 1;
    }
    let mut j = 0;
    while j + i < want.len() && j + i < lexo.len() && want[want.len() - 1 - j] == lexo[lexo.len() - 1 - j] {
        j += 1;
    }
    let (a, b) = (i.saturating_sub(1), want.len() - j.saturating_sub(1));
    if a < b { want[a..b].to_vec() } else { vec![] }
}

pub fn chain_runs(ch: &[i64], bad: &HashSet<(i64, i64)>) -> Vec<Vec<i64>> {
    let mut runs = vec![];
    let Some(&first) = ch.first() else { return runs };
    let mut cur = vec![first];
    for w in ch.windows(2) {
        if bad.contains(&(w[0], w[1])) {
            runs.push(std::mem::replace(&mut cur, vec![w[1]]));
        } else {
            cur.push(w[1]);
        }
    }
    runs.push(cur);
    runs.into_iter().filter(|x| x.len() >= 2).collect()
}

pub fn chain_waits(ch: &[i64], pred: &Pred) -> Vec<(i64, Vec<i64>)> {
    let pos: HashMap<i64, usize> = ch.iter().enumerate().map(|(q, &x)| (x, q)).collect();
    let mut out = vec![];
    for (q, &x) in ch.iter().enumerate() {
        let mut seen = HashSet::new();
        let mut todo: Vec<i64> = pred.get(&x).cloned().unwrap_or_default();
        let mut late = vec![];
        while let Some(p) = todo.pop() {
            if !seen.insert(p) {
                continue;
            }
            if pos.get(&p).map_or(false, |&pp| pp > q) {
                late.push(p);
            }
            if let Some(ps) = pred.get(&p) {
                todo.extend(ps);
            }
        }
        if !late.is_empty() {
            late.sort_by_key(|y| pos[y]);
            out.push((x, late));
        }
    }
    out
}

pub fn dag_close(want: &[i64], pred: &Pred) -> Vec<i64> {
    let mut pos: HashMap<i64, usize> = HashMap::new();
    for (q, &x) in want.iter().enumerate() {
        pos.insert(x, q);
    }
    let mut out = vec![];
    let mut done = HashSet::new();
    fn put(x: i64, stack: &mut HashSet<i64>, done: &mut HashSet<i64>, out: &mut Vec<i64>, pred: &Pred, pos: &HashMap<i64, usize>) {
        if done.contains(&x) || stack.contains(&x) {
            return;
        }
        stack.insert(x);
        let mut ps: Vec<i64> = pred.get(&x).cloned().unwrap_or_default();
        ps.sort_by_key(|y| pos.get(y).copied().unwrap_or(1 << 30));
        for p in ps {
            put(p, stack, done, out, pred, pos);
        }
        stack.remove(&x);
        done.insert(x);
        out.push(x);
    }
    for &x in want {
        put(x, &mut HashSet::new(), &mut done, &mut out, pred, &pos);
    }
    out
}

pub fn dag_after(pred: &Pred, x: i64) -> HashSet<i64> {
    let mut succ: HashMap<i64, Vec<i64>> = HashMap::new();
    for (&b, ps) in pred {
        for &a in ps {
            succ.entry(a).or_default().push(b);
        }
    }
    let mut seen = HashSet::new();
    let mut todo = vec![x];
    while let Some(t) = todo.pop() {
        for &y in succ.get(&t).map(|v| v.as_slice()).unwrap_or(&[]) {
            if seen.insert(y) {
                todo.push(y);
            }
        }
    }
    seen
}

/// The issue order the original has in a region, if it was read.
#[derive(Clone, Debug, Default)]
pub struct Wanted {
    pub region: i64,
    /// the order c2 issued
    pub issued: Vec<i64>,
    pub want: Option<Vec<i64>>,
    pub how: String,
    pub pred: Option<Pred>,
}

/// An `order` chain that gives a region the original's order.
#[derive(Clone, Debug)]
pub struct Chain {
    pub region: i64,
    pub chain: Vec<i64>,
    pub how: String,
    /// a node stands before one it waits on: the chain closed over our DAG, and (node, what it waits on)
    pub closed: Option<(Vec<i64>, Vec<(i64, Vec<i64>)>)>,
}

/// A chain per region whose order differs.
pub fn derive_orders(regions: &[Wanted]) -> Vec<Chain> {
    regions.iter().filter_map(|r| {
        let want = r.want.as_ref().filter(|w| !w.is_empty() && **w != r.issued)?;
        let chain = chain_of(want, &r.issued);
        if chain.len() < 2 {
            return None;
        }
        let closed = r.pred.as_ref().and_then(|pred| {
            let waits = chain_waits(&chain, pred);
            let ch = if waits.is_empty() { vec![] } else { chain_of(&dag_close(want, pred), &r.issued) };
            (ch.len() >= 2 && ch != chain).then_some((ch, waits))
        });
        Some(Chain { region: r.region, chain, how: r.how.clone(), closed })
    }).collect()
}

/// A pair of an order chain refused not-ready: `before` waits on nodes c2 has not issued.
#[derive(Clone, Debug)]
pub struct NotReady {
    pub before: i64,
    pub after: i64,
    pub waits: Vec<i64>,
}

fn order(func: &str, region: i64, chain: &[i64], hold: bool) -> OrderLine {
    OrderLine { func: func.into(), region: region as u32, chain: chain.iter().map(|x| *x as u32).collect(), hold }
}

/// `hold` lines for the refused pairs whose blocking nodes do not wait on the later node themselves.
pub fn hold_pairs(refused: &[(&OrderLine, &[NotReady])], pred: impl Fn(i64) -> Option<Pred>) -> Vec<OrderLine> {
    let mut out: Vec<OrderLine> = vec![];
    for (line, pairs) in refused.iter().filter(|x| !x.0.hold) {
        let pred = pred(line.region as i64);
        for p in pairs.iter().filter(|p| !p.waits.contains(&p.after)) {
            if let Some(pred) = &pred {
                let after = dag_after(pred, p.after);
                if after.contains(&p.before) || p.waits.iter().any(|x| after.contains(x)) {
                    continue;
                }
            }
            let h = order(&line.func, line.region as i64, &[p.before, p.after], true);
            if !out.contains(&h) {
                out.push(h);
            }
        }
    }
    out
}

/// A scheduling region's nodes: lex number -> instruction.
pub type Texts = BTreeMap<i64, String>;

/// Order lines named on one compile's scheduling regions, renamed to another compile's.
#[derive(Clone, Debug, Default)]
pub struct Renamed {
    pub lines: Vec<OrderLine>,
    pub gone: Vec<(OrderLine, &'static str)>,
    pub said: Vec<String>,
}

/// A region is found by its instructions (the nearest number among equals), a node by its text and its rank among the
/// region's nodes of that text.
pub fn remap_orders(lines: &[OrderLine], before: &[(i64, Texts)], after: &[(i64, Texts)]) -> Renamed {
    let sig = |t: &Texts| -> BTreeMap<String, usize> {
        let mut c = BTreeMap::new();
        t.values().for_each(|v| *c.entry(v.clone()).or_insert(0) += 1);
        c
    };
    let old: BTreeMap<i64, &Texts> = before.iter().map(|(r, t)| (*r, t)).collect();
    let mut out = Renamed::default();
    for l in lines {
        let r = l.region as i64;
        let ch: Vec<i64> = l.chain.iter().map(|x| *x as i64).collect();
        let Some(tx) = old.get(&r).filter(|tx| ch.iter().all(|q| tx.contains_key(q))) else {
            out.gone.push((l.clone(), "not in the compile the lines were named on"));
            continue;
        };
        let want = sig(tx);
        let Some((k, t)) = after.iter().filter(|(_, t)| sig(t) == want).min_by_key(|(k, _)| ((k - r).abs(), *k)) else {
            out.gone.push((l.clone(), "no region of the flow lines' compile has its instructions"));
            continue;
        };
        let ch2: Vec<i64> = ch.iter().map(|q| {
            let text = &tx[q];
            let rank = tx.iter().filter(|(_, y)| *y == text).position(|(x, _)| x == q).unwrap_or(0);
            t.iter().filter(|(_, y)| *y == text).map(|(x, _)| *x).nth(rank).unwrap_or(*q)
        }).collect();
        let new = order(&l.func, *k, &ch2, l.hold);
        if new != *l {
            out.said.push(format!("#   {} -> {}   (the flow lines' regions)", short(l), short(&new)));
        }
        out.lines.push(new);
    }
    for (g, why) in &out.gone {
        out.said.push(format!("#   {} dropped: {why}", short(g)));
    }
    out
}

/// `order R a < b`: the line without its function.
fn short(l: &OrderLine) -> String {
    format!("{} {} {}", if l.hold { "hold" } else { "order" }, l.region, l.chain.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" < "))
}

/// The saved questions' form of the three above.
fn asked(op: &str, inp: &Value) -> Value {
    static NONE: Vec<Value> = Vec::new();
    let rows = |v: &'_ Value| -> Vec<Value> { v.as_array().unwrap_or(&NONE).clone() };
    let int = |v: &Value| v.as_i64().unwrap_or(0);
    let line = |v: &Value| order(v[0].as_str().unwrap_or(""), int(&v[1]), &ints(&v[2]), v[3].as_bool().unwrap_or(false));
    let pred = |v: &Value| v.is_object().then(|| pred_of(v));
    match op {
        "derive_orders" => {
            let regions: Vec<Wanted> = rows(&inp["regions"]).iter().map(|r| Wanted { region: int(&r[0]), issued: ints(&r[1]), want: r[2].is_array().then(|| ints(&r[2])),
                how: r[3].as_str().unwrap_or("").into(), pred: pred(&r[4]) }).collect();
            json!(derive_orders(&regions).iter().map(|c| json!([inp["fname"], c.region, c.chain, c.how, c.closed])).collect::<Vec<_>>())
        }
        "hold_pairs" => {
            let chains: Vec<OrderLine> = rows(&inp["chains"]).iter().map(line).collect();
            let refused: HashMap<usize, Vec<NotReady>> = rows(&inp["refused"]).iter().map(|x| (int(&x[0]) as usize,
                rows(&x[1]).iter().map(|p| NotReady { before: int(&p[0]), after: int(&p[1]), waits: ints(&p[2]) }).collect())).collect();
            let dags = rows(&inp["dags"]);
            let of: Vec<(&OrderLine, &[NotReady])> = chains.iter().enumerate().filter_map(|(k, c)| Some((c, refused.get(&k)?.as_slice()))).collect();
            json!(hold_pairs(&of, |r| dags.iter().find(|d| int(&d[0]) == r).and_then(|d| pred(&d[1]))).iter().map(|h| json!([h.func, h.region, h.chain])).collect::<Vec<_>>())
        }
        _ => {
            let regions = |k: &str| -> Vec<(i64, Texts)> {
                rows(&inp[k]).iter().map(|x| (int(&x[0]), x[1].as_object().map(|o| o.iter().map(|(k, t)| (k.parse().unwrap_or(0), t.as_str().unwrap_or("").to_string())).collect()).unwrap_or_default())).collect()
            };
            let r = remap_orders(&rows(&inp["odirs"]).iter().map(line).collect::<Vec<_>>(), &regions("before"), &regions("after"));
            json!({"out": r.lines.iter().map(|l| json!([l.func, l.region, l.chain, l.hold])).collect::<Vec<_>>(),
                "gone": r.gone.iter().map(|(l, w)| json!([l.func, l.region, l.chain, l.hold, w])).collect::<Vec<_>>(), "say": r.said})
        }
    }
}

pub fn answer(inp: &Value) -> Result<Value, String> {
    Ok(match inp["op"].as_str().unwrap_or("") {
        "chain_of" => json!(chain_of(&ints(&inp["want"]), &ints(&inp["lexo"]))),
        "chain_runs" => {
            let bad: HashSet<(i64, i64)> = inp["bad"].as_array().map(|a| a.iter().map(|x| (x[0].as_i64().unwrap_or(0), x[1].as_i64().unwrap_or(0))).collect()).unwrap_or_default();
            json!(chain_runs(&ints(&inp["ch"]), &bad))
        }
        "chain_waits" => json!(chain_waits(&ints(&inp["ch"]), &pred_of(&inp["pred"])).iter().map(|(x, l)| json!([x, l])).collect::<Vec<_>>()),
        "dag_close" => json!(dag_close(&ints(&inp["want"]), &pred_of(&inp["pred"]))),
        "dag_after" => {
            let mut v: Vec<i64> = dag_after(&pred_of(&inp["pred"]), inp["x"].as_i64().unwrap_or(0)).into_iter().collect();
            v.sort();
            json!(v)
        }
        op @ ("derive_orders" | "hold_pairs" | "remap_orders") => asked(op, inp),
        op => return Err(format!("sched: unknown op {}", op)),
    })
}
