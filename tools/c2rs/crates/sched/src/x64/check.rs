//! The x64 replay against the trace (`--check`), the DAG predicted from the IL against the traced one (`--predict`),
//! and the default report.

use super::alias::{fn_alias_info, AliasInfo};
use super::dag::{predict_dag, predicted_sel, AliasMode};
use super::log::{complete, opts};
use super::sim::{simulate, EdgeLog, SimOpts};
use super::tables::Tables;
use super::types::{Func, Region, SelEntry};
use crate::build::Result;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

fn list(v: &[i64]) -> String {
    format!("[{}]", v.iter().map(i64::to_string).collect::<Vec<_>>().join(", "))
}

/// (regions issued in the model's order, regions checked), and the text.
pub fn check(tables: &Tables, fns: &mut [Func], show: usize) -> Result<(usize, usize, String)> {
    let (mut n, mut ok) = (0, 0);
    let mut bad = vec![];
    let mut k8 = None;
    for f in fns {
        let model = f.model();
        for (k, r) in f.regions.iter_mut().enumerate() {
            if r.sel.len() < 2 {
                continue;
            }
            complete(tables, &mut r.sel, model, &mut k8)?;
            let Some(sim) = simulate(&r.sel, opts(r, model), None) else { continue };
            let tr: Vec<i64> = r.sel.iter().map(|s| s.lex).collect();
            n += 1;
            if sim == tr {
                ok += 1;
            } else {
                bad.push((f.func.clone(), k, tr, sim));
            }
        }
    }
    let mut out = format!("sched: {} of {} regions issued in the model's order\n", ok, n);
    for (f, k, tr, sim) in bad.iter().take(show) {
        let _ = writeln!(out, "  {} region {}\n    traced {}\n    model  {}", f, k, list(tr), list(sim));
    }
    Ok((ok, n, out))
}

/// Counts of the predicted DAG against the traced one, and of the schedule from each.
#[derive(Default, Serialize, Debug)]
pub struct Counts {
    pub regions: usize,
    #[serde(rename = "edges traced")]
    pub edges_traced: usize,
    #[serde(rename = "edges predicted")]
    pub edges_predicted: usize,
    #[serde(rename = "edges both")]
    pub edges_both: usize,
    #[serde(rename = "edges same type+lat")]
    pub edges_same_type_lat: usize,
    #[serde(rename = "dag exact")]
    pub dag_exact: usize,
    pub nodes: usize,
    pub lat: usize,
    pub unit: usize,
    #[serde(rename = "static")]
    pub stat: usize,
    pub height: usize,
    #[serde(rename = "order traced dag")]
    pub order_traced_dag: usize,
    #[serde(rename = "order predicted dag")]
    pub order_predicted_dag: usize,
}

pub type Edges = HashMap<(i64, i64), (i64, i64)>;

#[derive(Serialize)]
pub struct Differing {
    pub func: String,
    pub region: usize,
    #[serde(skip)]
    pub traced: Edges,
    #[serde(skip)]
    pub predicted: Edges,
}

/// The predicted DAG of one region, simulated: (entries, order, scheduling-time edge changes).
pub fn predicted(tables: &Tables, r: &Region, alias: AliasMode, model: super::types::Model, info: Option<&AliasInfo>)
    -> Result<(Vec<SelEntry>, Option<Vec<i64>>, EdgeLog)> {
    let d = predict_dag(tables, r, alias, model, info)?;
    let sel: Vec<SelEntry> = predicted_sel(&d).into_iter().map(|p| p.sel).collect();
    let mut log = EdgeLog::default();
    let order = simulate(&sel, SimOpts { breaks: true, ..opts(r, model) }, Some(&mut log));
    Ok((sel, order, log))
}

fn comparable(r: &Region) -> bool {
    r.sel.len() >= 2 && r.nodes.as_ref().is_some_and(|n| !n.is_empty()) && r.sel.iter().all(|s| s.etype.is_some())
}

/// Edges, latencies, units and static priorities of the predicted DAG against the traced one, and the schedule from
/// each.
pub fn compare_dag(tables: &Tables, fns: &[Func], alias: AliasMode) -> Result<(Counts, Vec<Differing>)> {
    let mut c = Counts::default();
    let mut bad = vec![];
    let mut k8 = None;
    for f in fns {
        let info = match alias {
            AliasMode::Il => Some(fn_alias_info(tables, f)?),
            _ => None,
        };
        let model = f.model();
        for (k, r) in f.regions.iter().enumerate() {
            if !comparable(r) {
                continue;
            }
            let (pr, sim, elog) = predicted(tables, r, alias, model, info.as_ref())?;
            let lexof: HashMap<i64, i64> = r.sel.iter().filter_map(|s| Some((s.node?, s.lex))).collect();
            let exit = r.nodes.as_ref().map_or(0, |n| n.len() as i64) + 1;
            let mut te: Edges = HashMap::new();
            for s in &r.sel {
                for (&(to, lat), &ty) in s.succ.iter().zip(s.etype.iter().flatten()) {
                    te.insert((s.lex, lexof.get(&to).copied().unwrap_or(exit)), (ty, lat & 0xffff));
                }
            }
            let mut pe: Edges = HashMap::new();
            for s in &pr {
                for (&(to, lat), &ty) in s.succ.iter().zip(s.etype.iter().flatten()) {
                    pe.insert((s.lex, to), (ty, lat & 0xffff));
                }
            }
            // SchmdBreakDep removes the dependent edge when its consumer issues first, and DagMakeForwardControlDep
            // gives a producer left without successors a control edge to the next control point; the trace logs the
            // DAG at each node's issue, so its edges are the ones after those scheduling-time changes.
            for e in &elog.removed {
                pe.remove(e);
            }
            for &e in &elog.added {
                let (ty, lat) = pe.get(&e).copied().unwrap_or((0, 0));
                pe.insert(e, (ty | 0x80000, lat));
            }
            let both: BTreeSet<&(i64, i64)> = te.keys().filter(|k| pe.contains_key(k)).collect();
            c.regions += 1;
            c.edges_traced += te.len();
            c.edges_predicted += pe.len();
            c.edges_both += both.len();
            c.edges_same_type_lat += both.iter().filter(|k| te[**k] == pe[**k]).count();
            c.dag_exact += (te == pe) as usize;
            let by: HashMap<i64, &SelEntry> = pr.iter().map(|s| (s.lex, s)).collect();
            for s in &r.sel {
                c.nodes += 1;
                let Some(p) = by.get(&s.lex) else { continue };
                c.lat += (p.lat == s.lat) as usize;
                c.unit += (p.u == s.u) as usize;
                c.stat += (p.stat == s.stat) as usize;
                c.height += (p.height == s.height) as usize;
            }
            let tr: Vec<i64> = r.sel.iter().map(|s| s.lex).collect();
            let mut sel = r.sel.clone();
            complete(tables, &mut sel, model, &mut k8)?;
            let ok_tr = simulate(&sel, opts(r, model), None).as_ref() == Some(&tr);
            let ok_pr = sim.as_ref() == Some(&tr);
            c.order_traced_dag += ok_tr as usize;
            c.order_predicted_dag += ok_pr as usize;
            if te != pe || ok_tr != ok_pr {
                bad.push(Differing { func: f.func.clone(), region: k, traced: te, predicted: pe });
            }
        }
    }
    Ok((c, bad))
}

/// --predict: with the alias facts the compiler answered, with those derived from the IL and with the older IL-only
/// guess.
pub fn predict_report(tables: &Tables, fns: &[Func], show: usize) -> Result<String> {
    let mut out = String::new();
    let mut bad: Vec<Differing> = vec![];
    for (alias, what) in [(AliasMode::Logged, "IL + alias facts"), (AliasMode::Il, "IL only, alias facts from the IL"),
                          (AliasMode::Guess, "IL only, PAS guess")] {
        let (c, b) = compare_dag(tables, fns, alias)?;
        if bad.is_empty() {
            bad = b;
        }
        if c.regions == 0 {
            out.push_str("predict: no regions with IL (trace with --il / --predict)\n");
            return Ok(out);
        }
        let _ = writeln!(out, "predict ({}): {} regions; edges {} of {} traced reproduced ({} predicted; type and latency equal {}); \
            DAG exact {}; node latency {}, unit {}, height {}, static priority {} of {}; issue order exact: {} with the predicted DAG, {} with the traced one",
            what, c.regions, c.edges_both, c.edges_traced, c.edges_predicted, c.edges_same_type_lat, c.dag_exact, c.lat, c.unit, c.height,
            c.stat, c.nodes, c.order_predicted_dag, c.order_traced_dag);
    }
    for d in bad.iter().take(show) {
        let keys: BTreeSet<(i64, i64)> = d.traced.keys().chain(d.predicted.keys()).copied()
            .filter(|k| d.traced.get(k) != d.predicted.get(k)).collect();
        let e = |m: &Edges, k: &(i64, i64)| m.get(k).map_or("None".to_string(), |v| format!("({}, {})", v.0, v.1));
        let row: Vec<String> = keys.iter().take(4).map(|k| format!("{}->{} {}/{}", k.0, k.1, e(&d.traced, k), e(&d.predicted, k))).collect();
        let _ = writeln!(out, "  {} region {}: edges differ {}", d.func, d.region, row.join(", "));
    }
    Ok(out)
}

fn fields(p: i64, _flags: i64) -> String {
    format!("{} {} {} {} {} {}", p >> 23 & 1, p >> 15 & 1, p >> 10 & 0x1f, p >> 5 & 0x1f, p >> 1 & 1, p & 1)
}

/// The default report: each region's issued instructions; `ready`: the ready list at each cycle's start.
pub fn report(fns: &[Func], show_ready: bool) -> String {
    let mut out = String::new();
    for f in fns {
        let regs: Vec<&Region> = f.regions.iter().filter(|r| !r.sel.is_empty()).collect();
        if regs.is_empty() {
            continue;
        }
        let _ = writeln!(out, "## {}: {} regions scheduled", f.func, regs.len());
        for (k, r) in regs.iter().enumerate() {
            let _ = writeln!(out, "region {} ({} instructions)", k, r.sel.len());
            out.push_str("  cyc  #lex  instruction   line  B L ns ht C S        dyn  est lat unit\n");
            let (mut cyc, mut slot) = (None, 0);
            let mut ready = r.ready.iter();
            for s in &r.sel {
                if Some(s.cycle) != cyc {
                    (cyc, slot) = (Some(s.cycle), 0);
                    if show_ready {
                        if let Some(rl) = ready.next().filter(|x| !x.is_empty()) {
                            let row: Vec<String> = rl.iter().map(|(i, d)| format!("#{}:{:x}", i, d)).collect();
                            let _ = writeln!(out, "       ready: {}", row.join(" "));
                        }
                    }
                }
                let dy = s.dyn_.unwrap_or(0);
                let bonus = dy - s.stat;
                let c = if slot == 0 { s.cycle.to_string() } else { String::new() };
                let b = if bonus != 0 { format!(" +{}", bonus) } else { "   ".to_string() };
                let _ = writeln!(out, "  {:>3}  #{:<3} {:<13} {:>4}  {:<12} {:>8}{} {:>4} {:>3} {:>4}", c, s.lex, s.op, s.line,
                                 fields(s.stat, s.flags), format!("{:x}", dy), b, s.est, s.lat, s.unit);
                slot += 1;
            }
        }
    }
    out
}
