//! The flow derive's candidates (docs/c2/c2force.md "Flow"): from the sites c2 met, the flips worth one trial each, cheapest
//! first; and how far each site lies from the code that differs.

use crate::directive::{FlowKind, FlowLine, Site};
use crate::log::{FlowInfo, FlowSite};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};

/// The lines of one flip, and what c2 weighed there.
#[derive(Clone, Debug)]
pub struct Flip {
    pub lines: Vec<FlowLine>,
    pub why: String,
}

pub fn candidates(func: &str, sites: &[FlowSite]) -> Result<Vec<Flip>, String> {
    let base_of = |s: &str| s.split('#').next().unwrap_or("").to_string();
    let distinct: HashSet<(&str, &str)> = sites.iter().map(|x| (x.1.as_str(), x.2.as_str())).collect();
    let mut names: HashMap<(&str, String), usize> = HashMap::new();
    for (k, s) in &distinct {
        *names.entry((k, base_of(s))).or_insert(0) += 1;
    }
    let (mut seen, mut out, mut late): (HashSet<(&str, String)>, Vec<Flip>, Vec<Flip>) = Default::default();
    for (_, k, site, info) in sites {
        let kind = FlowKind::ALL.into_iter().find(|x| x.name() == k).ok_or_else(|| format!("flow site {k} {site}: no such kind"))?;
        let base = base_of(site);
        let name = if names[&(k.as_str(), base.clone())] == 1 { base.clone() } else { site.clone() };
        if seen.contains(&(k.as_str(), name.clone())) || kind == FlowKind::TailMerge && !matches!(info, FlowInfo::Walk { .. }) {
            continue;
        }
        seen.insert((k, name.clone()));
        let at = |kind: FlowKind, site: &str, on: bool| -> Result<FlowLine, String> { Ok(FlowLine { func: func.into(), kind, site: site.parse::<Site>()?, on }) };
        let same = || sites.iter().filter(|x| x.1 == *k && x.2 == *site).map(|x| &x.3);
        let rets = || same().filter_map(|i| match i { FlowInfo::Call { ret } => *ret, _ => None });
        match (kind, info) {
            (FlowKind::TailMerge, FlowInfo::Walk { walk }) => {
                let walk = walk.unwrap_or(0);
                if walk <= 0 {
                    continue;
                }
                match same().find_map(|i| match i { FlowInfo::Size { size, limit } => Some((size.unwrap_or(0), limit.unwrap_or(0))), _ => None }) {
                    Some((size, limit)) if size <= limit => {
                        let why = format!("size {size} <= {limit}");
                        let on = at(kind, &name, true)?;
                        let mut lines = vec![on.clone()];
                        for x in base.split(',') {
                            lines.push(at(FlowKind::CodeMotion, x, false)?);
                        }
                        out.push(Flip { lines: vec![on], why: why.clone() });
                        out.push(Flip { lines, why: format!("{why}; no copy back") });
                    }
                    _ => out.push(Flip { lines: vec![at(kind, &name, false)?], why: format!("{walk} matched") }),
                }
            }
            (FlowKind::CodeMotion, info) => {
                let (size, limit) = match info { FlowInfo::Size { size, limit } => (size.unwrap_or(0), limit.unwrap_or(0)), _ => (0, 0) };
                out.push(Flip { lines: vec![at(kind, &name, size > limit)?], why: format!("size {size}, limit {limit}") });
            }
            (FlowKind::Cse, _) => if rets().any(|r| r == 0) {
                late.push(Flip { lines: vec![at(kind, &name, false)?], why: "CSE'd: recomputed instead".into() });
            },
            _ => if rets().any(|r| r != 0) {
                late.push(Flip { lines: vec![at(kind, &name, false)?], why: "it returned nonzero".into() });
            },
        }
    }
    out.extend(late);
    Ok(out)
}

/// Our listing against the original's: per instruction its source line and its key's index (None: no key), and the keys that
/// differ, sorted. `base`: the line L<n> counts from.
#[derive(Clone, Debug, Default)]
pub struct Lines {
    pub of: Vec<Option<i64>>,
    pub base: i64,
    pub keys: Vec<Option<usize>>,
    pub bad: Vec<i64>,
}

impl Lines {
    /// How many instructions lie between a flip's jumps and the nearest differing one.
    pub fn distance(&self, f: &Flip) -> Option<i64> {
        self.near(f.lines.iter().flat_map(|l| [Some(l.site.a), l.site.b]).flatten().map(i64::from))
    }
    fn near(&self, sites: impl Iterator<Item = i64>) -> Option<i64> {
        let have: BTreeSet<i64> = self.of.iter().flatten().copied().collect();
        sites.filter_map(|n| {
            let want = self.base + n;
            let near = *have.iter().min_by_key(|x| (*x - want).abs())?;
            self.of.iter().zip(&self.keys).filter(|(l, _)| **l == Some(near)).filter_map(|(_, k)| {
                let k = (*k)? as i64;
                let q = self.bad.partition_point(|b| *b < k);
                [q.checked_sub(1), Some(q)].into_iter().flatten().filter_map(|j| self.bad.get(j)).map(|b| (b - k).abs()).min()
            }).min()
        }).min()
    }
}

/// The saved questions' form.
pub fn answer(inp: &Value) -> Result<Value, String> {
    static NONE: Vec<Value> = Vec::new();
    match inp["op"].as_str().unwrap_or("") {
        "candidates" => {
            let int = |v: &Value| v.as_i64();
            // a question may give what the walk and the size test said of one site together: the log has an event for each
            let sites: Vec<FlowSite> = inp["sites"].as_array().unwrap_or(&NONE).iter().flat_map(|x| {
                let i = &x[2];
                let has = |k: &str| i.get(k).is_some();
                let size = || FlowInfo::Size { size: int(&i["size"]), limit: int(&i["limit"]) };
                let infos = match () {
                    _ if has("walk") && has("size") => vec![FlowInfo::Walk { walk: int(&i["walk"]) }, size()],
                    _ if has("walk") => vec![FlowInfo::Walk { walk: int(&i["walk"]) }],
                    _ if has("ret") => vec![FlowInfo::Call { ret: i["ret"].as_u64() }],
                    _ => vec![size()],
                };
                infos.into_iter().map(|info| (String::new(), x[0].as_str().unwrap_or("").into(), x[1].as_str().unwrap_or("").into(), info)).collect::<Vec<FlowSite>>()
            }).collect();
            let text = |l: &FlowLine| format!("{} {} {}", l.kind.name(), l.site, if l.on { "on" } else { "off" });
            Ok(json!(candidates("f", &sites)?.iter().map(|f| json!([f.lines.iter().map(text).collect::<Vec<_>>(), f.why])).collect::<Vec<_>>()))
        }
        op => Err(format!("flow: unknown op {op}")),
    }
}

/// .. of the distances.
pub fn distances(inp: &Value) -> Result<Value, String> {
    let ints = |k: &str| -> Result<Vec<Option<i64>>, String> {
        inp[k].as_array().ok_or(k.to_string())?.iter().map(|x| if x.is_null() { Ok(None) } else { x.as_i64().map(Some).ok_or(k.to_string()) }).collect()
    };
    let l = Lines { of: ints("lines")?, base: inp["base"].as_i64().ok_or("base")?, keys: ints("kidx")?.into_iter().map(|k| k.map(|k| k as usize)).collect(), bad: ints("bad")?.into_iter().flatten().collect() };
    let mut out = vec![];
    for c in inp["sites"].as_array().ok_or("sites")? {
        let mut at = vec![];
        for s in c.as_array().ok_or("site")? {
            let s: Site = s.as_str().ok_or("site")?.parse()?;
            at.extend([Some(s.a), s.b].into_iter().flatten().map(i64::from));
        }
        out.push(l.near(at.into_iter()));
    }
    Ok(json!(out))
}
