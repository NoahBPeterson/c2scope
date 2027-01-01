//! The requests of the Python tools that import from c2sched.py, schedwant.py, c2sched_x64.py and tools/x360/ppcalign.py
//! (and of the tests): one JSON request, one JSON answer. The modules are thin starts of this.

use crate::build::{short, Result, Sched};
use crate::matching::{anchor_map, final_offsets, want_from_listing, want_from_orig, Ins, Keys, Matchable, Ours};
use crate::models::Xenon;
use crate::ppc;
use crate::replay::{Graph, E4};
use crate::want::{dagdiff, etype, Reg};
use crate::x64;
use crate::x86log::{instr_text, parse, Func, Region, Tid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use toolchain::workspace::{Env, Workspace};

#[derive(Deserialize)]
pub struct RegionIn {
    region: Region,
    #[serde(default)]
    txt: HashMap<Tid, String>,
}

#[derive(Deserialize)]
pub struct Listed {
    cs: Vec<Ins>,
    #[serde(default)]
    addrs: Vec<i64>,
}

#[derive(Deserialize)]
pub struct PpcIn {
    regions: Vec<ppc::Region>,
    code: Vec<ppc::Ins>,
}

#[derive(Deserialize)]
pub struct WordsIn {
    words: Vec<u32>,
    relocs: BTreeMap<usize, (u32, String)>,
    orig: Vec<u32>,
    base: i64,
}

/// A request with the rows of the synthetic model opcodes its functions use (an export's `oprows`).
#[derive(Deserialize)]
struct Envelope {
    req: Request,
    #[serde(default)]
    oprows: Option<x64::types::OpRows>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Hooks,
    /// the x64 scheduler probes (c2sched_x64.py under /LTCG)
    Hooks64 { ready: bool, il: bool },
    /// schedwant.py's probes of this build (under /LTCG)
    SchedwantHooks,
    Have1700,
    /// (OpSchedInfoK8, the opcode name table, the opcode count) of this build
    OpschedK8,
    ParseX64 { log: String },
    Parse { log: String, func: String },
    InstrText { pre: Vec<String>, #[serde(default)] regions: Vec<Region> },
    Short { text: String },
    OpCost { op: i64 },
    Etype { t: i64 },
    /// the region's nodes, issued order and holding edges
    Region(RegionIn),
    /// the replay of the traced DAG gives the traced order and priorities
    ReplayExact { region: Region },
    /// the issued order of the region's nodes under another DAG (tools/dagreplay.py)
    Replay { region: Region, edges: Vec<E4> },
    AnchorMap { ours: Vec<Ins>, orig: Vec<Ins>, #[serde(default)] text: bool },
    WantFromOrig { region: Region, #[serde(default)] txt: HashMap<Tid, String>, orig: Vec<Ins>, ours: Option<Vec<Ins>>, amap: Option<BTreeMap<usize, usize>> },
    WantFromListing {
        region: Region,
        #[serde(default)]
        txt: HashMap<Tid, String>,
        offmap: HashMap<Tid, i64>,
        ours: Listed,
        orig: Vec<Ins>,
        amap: BTreeMap<usize, usize>,
        #[serde(default)]
        loose: bool,
    },
    FinalOffsets { log: String, func: String, hk: usize },
    Dagdiff { region: Region, #[serde(default)] txt: HashMap<Tid, String>, want: Vec<Tid>, name: Option<String>, k: Option<usize> },
    // ---- tools/x360/ppcalign.py
    PpcListing { text: String, func: String },
    PpcCoff { path: String, func: String },
    PpcOrigWords { path: Option<String>, func: Option<String>, image: Option<String>, va: Option<i64>, size: Option<usize> },
    PpcMask { reloc: Option<(u32, String)> },
    PpcTargetOk { word: u32, at: usize, reloc: (u32, String), base: i64, #[serde(default)] addend: i64 },
    PpcFrameRegister { code: Vec<ppc::Ins> },
    PpcKind { node: ppc::Node },
    PpcMismatch { node: ppc::Node, ins: ppc::Ins, frame: String },
    PpcPlace(PpcIn),
    PpcCompare { region: ppc::Region, place: ppc::Place, words: WordsIn },
    PpcAlign { case: PpcIn, words: WordsIn },
    PpcRegions { regions: Vec<Region>, txt: HashMap<Tid, String> },
    PpcExtended { spec: String },
    PpcEmitHook,
    // ---- the x64 model on exports (tests)
    LoadExport { path: String },
    Check { functions: Vec<x64::types::Func> },
    Compare { functions: Vec<x64::types::Func>, alias: String },
    Simulate {
        region: x64::types::Region,
        model: x64::types::Model,
        #[serde(default)]
        breaks: bool,
        #[serde(default)]
        hold: bool,
        /// use the region's prologue counters
        #[serde(default)]
        prolog: bool,
        prolog_max: Option<i64>,
    },
    Predict { region: x64::types::Region, model: x64::types::Model },
    /// the predicted DAG simulated: the scheduling-time edge changes
    PredictSim { region: x64::types::Region, model: x64::types::Model },
    Reginfo { #[serde(default)] names: Vec<String>, #[serde(default)] numbers: Vec<i64> },
    Leaf { text: String, kind: Option<i64> },
    KillReg { regs: Vec<i64>, bnd: i64, names: bool },
    Fusible { entry: x64::types::SelEntry, cc: Option<i64> },
    AtomCallbacks { entry: x64::types::SelEntry },
    AliasIl { functions: Vec<x64::types::Func> },
    AliasSynthetic { il: Vec<String>, params: Vec<String>, pairs: Vec<(i64, i64)> },
}

fn json<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|e| e.to_string())
}

fn x86reg(b: &Sched, r: &RegionIn) -> Result<Reg<'static>> {
    let xenon = if b.model == crate::build::Model::Xenon { Some(Arc::new(Xenon::of(b)?)) } else { None };
    Ok(Reg::X86(Graph::new(b, &r.region, xenon)?, r.txt.clone()))
}

fn alias_mode(s: &str) -> x64::dag::AliasMode {
    match s {
        "il" => x64::dag::AliasMode::Il,
        "guess" => x64::dag::AliasMode::Guess,
        _ => x64::dag::AliasMode::Logged,
    }
}

/// `root`: the checkout; `build`: C2_BUILD.
pub fn call(root: &str, build: &str, request: &str) -> Result<String> {
    let mut env = Env::process();
    env.set("C2_BUILD", build);
    let b = Sched::new(Workspace::new(root, env))?;
    let tables = x64::tables::Tables::new(&b);
    let Envelope { req, oprows } = serde_json::from_str(request).map_err(|e| format!("request: {}", e))?;
    if let Some(rows) = &oprows {
        tables.install_oprows(rows)?;
    }
    match req {
        Request::Hooks => json(&super::c2sched::hooks(&b)?),
        Request::Hooks64 { ready, il } => json(&x64::log::hooks(&b, ready, il)?),
        Request::SchedwantHooks => json(&super::schedwant::probes(&b)?),
        Request::Have1700 => json(&tables.c2_1700_path().is_some()),
        Request::OpschedK8 => json(&b.opsched_k8()?),
        Request::ParseX64 { log } => json(&x64::log::parse(&tables, &log)?),
        Request::Parse { log, func } => json::<Vec<Func>>(&parse(&log, &func, &b)?),
        Request::InstrText { pre, regions } => json(&instr_text(&pre, &regions, &b)),
        Request::Short { text } => json(&short(&text)),
        Request::OpCost { op } => json(&b.op_cost(op)?),
        Request::Etype { t } => json(&etype(t)),
        Request::ReplayExact { region } => {
            let xenon = if b.model == crate::build::Model::Xenon { Some(Arc::new(Xenon::of(&b)?)) } else { None };
            let g = Graph::new(&b, &region, xenon)?;
            let got = g.replay(&g.edges, &HashMap::new())?;
            json(&(got.order == g.order && g.nodes.iter().all(|(t, n)| got.prio.get(t) == Some(&n.prio))))
        }
        Request::Replay { region, edges } => {
            let xenon = if b.model == crate::build::Model::Xenon { Some(Arc::new(Xenon::of(&b)?)) } else { None };
            json(&Graph::new(&b, &region, xenon)?.replay(&edges, &HashMap::new())?.order)
        }
        Request::Region(r) => {
            let reg = x86reg(&b, &r)?;
            #[derive(Serialize)]
            struct Out {
                order: Vec<Tid>,
                holds: Vec<(Tid, Tid)>,
            }
            json(&Out { order: reg.order().to_vec(), holds: crate::want::holds_of(&reg) })
        }
        Request::AnchorMap { ours, orig, text } => json(&anchor_map(&ours, &orig, text)),
        Request::WantFromOrig { region, txt, orig, ours, amap } => {
            let reg = RegionIn { region, txt };
            let r = x86reg(&b, &reg)?;
            let lex = |t: Tid| r.lex(t);
            let text = |t: Tid| reg.txt.get(&t).cloned();
            let m = Matchable { nodes: r.keys(), lex: &lex, text: &text, order: r.order() };
            let o = ours.as_deref().zip(amap.as_ref());
            json(&want_from_orig(&m, &orig, o))
        }
        Request::WantFromListing { region, txt, offmap, ours, orig, amap, loose } => {
            let reg = RegionIn { region, txt };
            let r = x86reg(&b, &reg)?;
            let lex = |t: Tid| r.lex(t);
            let text = |t: Tid| reg.txt.get(&t).cloned();
            let m = Matchable { nodes: r.keys(), lex: &lex, text: &text, order: r.order() };
            let o = Ours::new(&ours.cs, &ours.addrs);
            let (w, p) = want_from_listing(&m, &offmap, &o, &Keys::of(&orig), &orig, &amap, loose);
            json(&(w, p.window))
        }
        Request::FinalOffsets { log, func, hk } => json(&final_offsets(&log, &func, hk, b.is_x64())),
        Request::Dagdiff { region, txt, want, name, k } => {
            let reg = RegionIn { region, txt };
            let r = x86reg(&b, &reg)?;
            let mut out = String::new();
            let block = dagdiff(&r, &want, name.as_deref().zip(k), &mut out)?;
            json(&(out, block))
        }
        Request::PpcListing { text, func } => json(&ppc::listing(&text, &func)?),
        Request::PpcCoff { path, func } => json(&ppc::coff(&path, &func)?),
        Request::PpcOrigWords { path, func, image, va, size } => json(&ppc::orig_words(path.as_deref(), func.as_deref().unwrap_or(""),
                                                                                      image.as_deref(), va, size.unwrap_or(0))?),
        Request::PpcMask { reloc } => json(&ppc::mask(reloc.as_ref())),
        Request::PpcTargetOk { word, at, reloc, base, addend } => json(&ppc::target_ok(word, at, &reloc, base, addend)),
        Request::PpcFrameRegister { code } => json(&ppc::frame_register(&code)),
        Request::PpcKind { node } => json(&ppc::kind(&ppc::Table::of(&b)?, &node)),
        Request::PpcMismatch { node, ins, frame } => json(&ppc::mismatch(&ppc::Table::of(&b)?, &node, &ins, &frame)),
        Request::PpcPlace(c) => json(&ppc::place(&ppc::Table::of(&b)?, &c.regions, &c.code)),
        Request::PpcCompare { region, place, words: w } => json(&ppc::compare(&region, &place, &w.words, &w.relocs, &w.orig, w.base)),
        Request::PpcAlign { case, words: w } => {
            json(&ppc::align(&ppc::Table::of(&b)?, &case.regions, &case.code, &w.words, &w.relocs, &w.orig, w.base))
        }
        Request::PpcRegions { regions, txt } => json(&ppc::regions_of(&regions, &txt)),
        Request::PpcExtended { spec } => json(&ppc::extended(&spec)),
        Request::PpcEmitHook => {
            let core = b.core_build()?;
            let cf = core.get("dll").and_then(|d| d.get("curfunc")).and_then(|c| c.as_str()).map(String::from).unwrap_or_else(|| "None".into());
            json(&format!("@EncEmitFunc@4=g{0}>0>0>4$,g{0}>0>8>0>0x1c%+", cf))
        }
        Request::LoadExport { path } => json(&x64::log::load_export(&tables, &path)?),
        Request::Check { mut functions } => {
            let (ok, n, text) = x64::check::check(&tables, &mut functions, 0)?;
            json(&(ok, n, text))
        }
        Request::Compare { functions, alias } => {
            let (c, bad) = x64::check::compare_dag(&tables, &functions, alias_mode(&alias))?;
            json(&(c, bad))
        }
        Request::Simulate { region, model, breaks, hold, prolog, prolog_max } => {
            let mut sel = region.sel.clone();
            x64::log::complete(&tables, &mut sel, model, &mut None)?;
            let mut o = x64::sim::SimOpts { breaks, fusion: hold, ..x64::sim::SimOpts::new(model) };
            if prolog {
                o.prolog = region.prolog.unwrap_or([0; 3]);
                o.prolog_max = region.prolog_max.unwrap_or(o.prolog_max);
            }
            o.prolog_max = prolog_max.unwrap_or(o.prolog_max);
            let mut log = x64::sim::EdgeLog::default();
            let order = x64::sim::simulate(&sel, o, Some(&mut log));
            json(&(order, log.removed, log.added))
        }
        Request::Predict { region, model } => {
            let d = x64::dag::predict_dag(&tables, &region, x64::dag::AliasMode::Logged, model, None)?;
            #[derive(Serialize)]
            struct Succ {
                to: i64,
                #[serde(rename = "type")]
                ty: i64,
                brk: Option<i64>,
            }
            // a node's index is its lexical index
            let got: BTreeMap<usize, Vec<Succ>> = d.nodes.iter().enumerate()
                .map(|(k, n)| {
                    let succ = n.succ.iter().map(|&e| {
                        let e = &d.edges[e];
                        Succ { to: e.to as i64, ty: e.ty, brk: (e.brk != 0).then_some(e.brk) }
                    });
                    (k, succ.collect())
                })
                .collect();
            json(&got)
        }
        Request::PredictSim { region, model } => {
            let (_, _, log) = x64::check::predicted(&tables, &region, x64::dag::AliasMode::Logged, model, None)?;
            json(&(log.removed, log.added))
        }
        Request::Reginfo { names, numbers } => {
            let r = tables.regnames()?;
            let got: Vec<(i64, i64, i64)> = names.iter().map(|n| r.get(n).copied().unwrap_or(0)).chain(numbers)
                .map(x64::il::reginfo).collect();
            json(&got)
        }
        Request::Leaf { text, kind } => {
            let l = x64::il::leaf(&tables, &text, kind, 0)?;
            let regs = tables.regnames()?;
            let name = |r: Option<i64>| regs.iter().filter(|x| Some(*x.1) == r).map(|x| x.0.clone()).min();
            json(&(l.reg, name(l.base), name(l.index), l.scale, l.pas, l.disp))
        }
        Request::KillReg { regs, bnd, names } => {
            json(&regs.iter().map(|&r| tables.kill_reg(r, bnd, names).map(|x| (x, x64::il::reginfo(x)))).collect::<Result<Vec<_>>>()?)
        }
        Request::Fusible { entry, cc } => json(&x64::sim::fusible(&entry, cc)),
        Request::AtomCallbacks { entry } => {
            let v = x64::cost::View::of_sel(&entry);
            json(&(x64::cost::atom_port(&tables, &v)?, x64::cost::atom_throughput(&tables, &v)?, x64::cost::atom_latency(&tables, &v)?,
                   x64::cost::atom_unit(&tables, &v)?))
        }
        Request::AliasIl { functions } => {
            // (pas right, wrong, member right, wrong)
            let mut n = [0usize; 4];
            for f in &functions {
                let info = x64::alias::fn_alias_info(&tables, f)?;
                for r in &f.regions {
                    let (Some(nodes), Some(a)) = (r.nodes.as_ref().filter(|n| !n.is_empty()), r.alias.as_ref()) else { continue };
                    let mut nodes: Vec<_> = nodes.iter().collect();
                    nodes.sort_by_key(|n| n.lex);
                    let tups = nodes.into_iter().map(|n| x64::il::il_tuple(&tables, n)).collect::<Result<Vec<_>>>()?;
                    let x = x64::alias::Facts::Il(Box::new(x64::alias::ILAlias::new(&tups, &info)));
                    let leaf = x64::il::Leaf::default();
                    for &(a, b, t) in &a.pas {
                        n[(x64::alias::pas_interf(Some(a), Some(b), Some(&x), &leaf, &leaf) != (t != 0)) as usize] += 1;
                    }
                    for &(a, b, t) in &a.memb {
                        n[2 + (x64::alias::memb_interf(Some(a), Some(b), Some(&x)) != (t != 0)) as usize] += 1;
                    }
                }
            }
            json(&n)
        }
        Request::AliasSynthetic { il, params, pairs } => {
            let tups = il.iter().enumerate().map(|(k, il)| {
                x64::il::il_tuple(&tables, &x64::types::NodeRec { tflags: 1, lex: k as i64 + 1, il: Some(il.clone()), ..Default::default() })
            }).collect::<Result<Vec<_>>>()?;
            let info = x64::alias::AliasInfo { params: params.into_iter().collect(), ..Default::default() };
            let x = x64::alias::ILAlias::new(&tups, &info);
            json(&pairs.iter().map(|&(a, b)| x.pas_answer(a, b)).collect::<Vec<_>>())
        }
    }
}
