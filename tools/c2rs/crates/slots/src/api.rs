//! The questions the Python tools still ask (c2force.py, realize.py, framefields.py, effectmine.py, x87round.py),
//! answered in their process through the extension module (crates/pyext): JSON in, JSON out. The thin forms of the
//! answers are in tools/c2slots.py and tools/slotwant.py.

use crate::build::BuildInfo;
use crate::compile;
use crate::listing::{listing_slots, read_text};
use crate::model::{run_edits, Res, Why};
use crate::orig::{self, image_orig, parse_orig, CalleePop, Insn, OrigMap};
use crate::report;
use crate::types::*;
use crate::want;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use trace::regmap::{Asm, Counts};
use toolchain::unit::Map as UnitMap;
use toolchain::workspace::{Env, Workspace};

/// {"question": {arguments}} (externally tagged: an internally tagged enum would buffer the snapshot, and its number
/// keys would stay strings)
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Request {
    BuildInfo {},
    /// {name, stack, params, listing: {..}} of one function's listing symbols; null: no such PROC
    ListingSlots { asm: String, func: String },
    /// the functions of a trace log that `func` selects, each as its snapshot (with the listing's names)
    Snapshots { log: String, func: String, asm: String, #[serde(default)] unit: Option<UnitMap> },
    /// the model on a snapshot, in the given order
    Run { snap: Box<Snapshot>, order: Option<Vec<ElemId>> },
    RunEdits { snap: Box<Snapshot>, edits: Vec<String> },
    /// differences from the trace, the final offsets and their agreement with the listing
    Check { snap: Box<Snapshot> },
    Ename { snap: Box<Snapshot>, i: ElemId },
    Resolve { snap: Box<Snapshot>, name: String, #[serde(default)] unit: Option<UnitMap> },
    OrigMap { snap: Box<Snapshot>, asm: String, ins: Vec<Insn>, image: Option<String> },
    OrigSlots { ins: Vec<Insn> },
    AlignIns { ours: Vec<Asm>, orig: Vec<Asm> },
    ReadOrig { path: Option<String>, image: Option<String>, va: Option<u64> },
    OrigKeysOurdepth { snap: Box<Snapshot>, asm: String, ins: Vec<Insn> },
    MergeOrig { om: Vec<(ElemId, i64, usize, usize)>, votes: Vec<(ElemId, Vec<(i64, usize)>)> },
    FrameAlloc { ins: Vec<Asm> },
    OurFrame { asm: String, func: String },
}

#[derive(Serialize)]
struct LogOut {
    tries: Vec<(usize, Value)>,
    res: usize,
    new: bool,
}

#[derive(Serialize)]
struct ColOut {
    members: Vec<ElemId>,
    size: i64,
    uses: i64,
    align: i64,
    gs: i64,
    poff: Option<i64>,
}

fn res_json(res: &Res) -> Value {
    let why = |w: &Why| match w {
        Why::Size => json!("size"),
        Why::Align => json!("align"),
        Why::Gs => json!("gs"),
        Why::Conf(m) => json!(["conf", m]),
    };
    let col = |k: &usize| {
        let c = &res.arena[*k];
        ColOut { members: c.members.clone(), size: c.size, uses: c.uses, align: c.align, gs: c.gs, poff: c.poff }
    };
    let log: std::collections::BTreeMap<ElemId, LogOut> = res.log.iter()
        .map(|(i, l)| (*i, LogOut { tries: l.tries.iter().map(|(c, w)| (*c, why(w))).collect(), res: l.res, new: l.new }))
        .collect();
    let offs: std::collections::BTreeMap<ElemId, Option<i64>> = res.offs.iter().map(|(i, o)| (*i, *o)).collect();
    let created: Vec<ColOut> = (0..res.arena.len()).map(|k| col(&k)).collect();
    let cols: Vec<ColOut> = res.perm.iter().map(col).collect();
    json!({"cols": cols, "created": created, "T": res.t, "undo": res.undo, "sort": res.sort, "bases": res.bases,
           "offs": offs, "log": log, "nfixed": res.nfixed, "joins": res.joins})
}

fn om_of(om: &OrigMap) -> Vec<(ElemId, i64, usize, usize)> {
    om.iter().map(|(i, v)| (*i, v.0, v.1, v.2)).collect()
}

fn answer(ws: &Workspace, req: Request) -> R<Value> {
    let x64 = crate::cli::is_x64(ws);
    let to = |v: &dyn erased::Json| v.value();
    Ok(match req {
        Request::BuildInfo {} => {
            let b = BuildInfo::load(ws)?;
            json!({"name": b.name, "hooks": b.hooks, "expanded": b.expanded_hooks(), "roles": to(&b.roles), "sbv": to(&b.sbv),
                   "v13": b.v13, "sym": b.sym, "sorted": b.sorted, "gsbit": b.gsbit, "gs_join_probe": b.gs_join_probe,
                   "besp": b.besp, "dbl8": b.dbl8, "regsym_stride": b.regsym_stride, "symsize": b.symsize,
                   "pushed_scale": b.pushed_scale, "alloca_bits": b.alloca_bits, "rules": to(&b.rules)})
        }
        Request::ListingSlots { asm, func } => to(&listing_slots(&read_text(&asm)?, &func)),
        Request::Snapshots { log, func, asm, unit } => {
            let info = BuildInfo::load(ws)?;
            let snaps = compile::functions(&log, &info, &func)?.iter()
                .map(|f| compile::named_snapshot(f, &info, &asm, unit.as_ref())).collect::<R<Vec<_>>>()?;
            to(&snaps)
        }
        Request::Run { snap, order } => {
            let order = order.unwrap_or_else(|| snap.base_order());
            res_json(&crate::model::model_of(&snap).run(&order, true)?)
        }
        Request::RunEdits { snap, edits } => {
            let (res, ed) = run_edits(&snap, &edits)?;
            json!({"res": res_json(&res), "elems": to(&ed.elems)})
        }
        Request::Check { snap } => {
            let m = report::modelled(&snap)?;
            let fin = report::final_offsets(&snap, &m, crate::ebpadj::AdjMode::Trace);
            let agree = fin.as_ref().map(|f| report::listing_agree(&snap, f));
            let fin = fin.map(|f| f.into_iter().collect::<std::collections::BTreeMap<_, _>>());
            json!({"bad": m.bad, "final": to(&fin), "agree": to(&agree)})
        }
        Request::Ename { snap, i } => json!(snap.ename(i)),
        Request::Resolve { mut snap, name, unit } => {
            snap.unit = unit;
            json!(snap.resolve(&name)?)
        }
        Request::OrigMap { snap, asm, ins, image } => {
            let mut pop = image.as_ref().map(|i| CalleePop::open(i)).transpose()?;
            let (om, oi) = orig::orig_map(&snap, &asm, &ins, pop.as_mut(), x64)?;
            json!({"om": om_of(&om), "info": to(&oi)})
        }
        Request::OrigSlots { ins } => {
            let (slots, info) = orig::orig_slots(&ins, None, x64);
            json!({"slots": slots, "info": to(&info)})
        }
        Request::AlignIns { ours, orig } => json!(orig::align_ins(&ours, &orig, x64)),
        Request::ReadOrig { path, image, va } => {
            let ins = match (path, image) {
                (Some(p), _) => parse_orig(&read_text(&p)?)?,
                (None, Some(i)) => image_orig(&i, va.ok_or_else(|| Error("an image needs a VA".into()))?, x64)?,
                (None, None) => return err("read_orig: a path or an image"),
            };
            to(&ins)
        }
        Request::OrigKeysOurdepth { snap, asm, ins } => {
            let votes: Vec<(ElemId, Vec<(i64, usize)>)> = want::orig_keys_ourdepth(&snap, &asm, &ins)?.into_iter()
                .map(|(i, c)| (i, c.0.into_iter().collect())).collect();
            to(&votes)
        }
        Request::MergeOrig { om, votes } => {
            let om: OrigMap = om.into_iter().map(|(i, k, n, t)| (i, (k, n, t))).collect();
            let votes = votes.into_iter().map(|(i, v)| (i, Counts(v.into_iter().collect()))).collect();
            to(&om_of(&want::merge_orig(&om, &votes)))
        }
        Request::FrameAlloc { ins } => json!(want::frame_alloc(&ins)),
        Request::OurFrame { asm, func } => json!(want::our_frame(&asm, &func, x64)),
    })
}

/// Any serialisable answer as a JSON value.
mod erased {
    use serde_json::Value;
    pub trait Json {
        fn value(&self) -> Value;
    }
    impl<T: serde::Serialize> Json for T {
        fn value(&self) -> Value {
            serde_json::to_value(self).unwrap_or(Value::Null)
        }
    }
}

/// One question about the checkout at `root`, with this process's environment (C2_BUILD): {"ok": answer} or
/// {"error": message}.
pub fn call(root: &str, request: &str) -> String {
    let ws = Workspace::new(root, Env::process());
    let got = serde_json::from_str::<Request>(request).map_err(|e| Error(format!("c2slots: bad request: {e}")))
        .and_then(|r| answer(&ws, r));
    match got {
        Ok(v) => json!({"ok": v}).to_string(),
        Err(e) => json!({"error": e.0}).to_string(),
    }
}
