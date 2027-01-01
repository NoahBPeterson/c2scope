//! The model search: single model edits, pairs of the most promising ones (and a third), replayed with the packer
//! model and scored by the wants met; and why a `with:` want is not met.

use super::{off, Kind, Offs, Want};
use crate::model::{align4, model_of, run_edits, Res, Why};
use crate::types::*;
use rayon::prelude::*;
use std::collections::{BTreeSet, HashMap, HashSet};

/// (weight of the wants met, elements sharing slots as in the original, -|frame - orig|, -elements moved): larger is
/// better.
pub type Score = [i64; 4];

pub struct Ctx<'a> {
    pub wants: &'a [Want],
    /// {element: the original's address} of the well-voted elements of 8+ bytes
    pub orig_part: &'a [(ElemId, i64)],
    pub orig_frame: Option<i64>,
}

impl Ctx<'_> {
    /// Elements of orig_part whose slot-mates (among orig_part) are the original's.
    pub fn agreement(&self, offs: &Offs) -> i64 {
        let mut ours: HashMap<Option<i64>, BTreeSet<ElemId>> = HashMap::new();
        let mut orig: HashMap<i64, BTreeSet<ElemId>> = HashMap::new();
        for &(i, o) in self.orig_part {
            ours.entry(off(offs, i)).or_default().insert(i);
            orig.entry(o).or_default().insert(i);
        }
        self.orig_part.iter().filter(|(i, o)| ours[&off(offs, *i)] == orig[o]).count() as i64
    }

    pub fn score(&self, offs: &Offs, frame: Option<i64>, base: &Offs, sizes: &HashMap<ElemId, i64>) -> Score {
        let met: i64 = self.wants.iter().filter(|w| w.met(offs, frame, sizes)).map(|w| w.w).sum();
        let fd = match (frame, self.orig_frame) {
            (Some(f), Some(o)) => -(f - o).abs(),
            _ => 0,
        };
        let mv = if base.is_empty() {
            0
        } else {
            let keys: HashSet<ElemId> = offs.keys().chain(base.keys()).copied().collect();
            -(keys.into_iter().filter(|&i| off(base, i) != off(offs, i)).count() as i64)
        };
        [met, self.agreement(offs), fd, mv]
    }
}

/// The log's entry of the element's colouring, if it got a colour.
fn colour_of(res: &Res, i: ElemId) -> Option<usize> {
    res.log.get(&i).map(|l| l.res)
}

/// Why a and b are not in one colour (the decision of the later-visited one): (words, X, Y, the conflicting members).
pub fn why_with(s: &Snapshot, res: &Res, a: ElemId, b: ElemId) -> R<(String, ElemId, ElemId, Vec<ElemId>)> {
    let order = s.base_order();
    let at = |i: ElemId| order.iter().position(|&j| j == i).ok_or_else(|| Error(format!("no element #{i}")));
    let (x, y) = if at(a)? > at(b)? { (a, b) } else { (b, a) };
    let log = res.log.get(&x);
    let Some(cy) = colour_of(res, y) else {
        return Ok((format!("{}: {} has no local colour (a parameter home?)", s.ename(x), s.ename(y)), x, y, vec![]));
    };
    let tried: HashMap<usize, &Why> = log.iter().flat_map(|l| l.tries.iter().map(|t| (t.0, &t.1))).collect();
    let col = res.arena.get(cy);
    let e = &s.elems[&x];
    let made = col.and_then(|c| c.members.first()).map_or_else(|| "?".to_string(), |&m| s.ename(m));
    let mut out = format!("{} (size {}, uses {}, visit {}) is visited after {} (visit {}, colour {cy} made by {made}): ",
                          s.ename(x), e.size, e.uses, at(x)?, s.ename(y), at(y)?);
    let mut blockers = vec![];
    let w = tried.get(&cy);
    match (w, log) {
        (Some(Why::Size), _) => {
            out += &format!("colour {cy} is refused for size ({} > 2 x the colour's size then)", e.size);
        }
        (Some(Why::Conf(m)), _) => {
            let mdl = model_of(s);
            for &k in col.map_or(&[][..], |c| &c.members) {
                if at(k)? < at(x)? && (mdl.lodb(x)?.test(k as i64) || mdl.lodb(k)?.test(x as i64)) {
                    blockers.push(k);
                }
            }
            let names: Vec<String> = blockers.iter().map(|&k| s.ename(k)).collect();
            let with = if names.is_empty() { s.ename(*m) } else { names.join(", ") };
            out += &format!("colour {cy} is refused for a conflict with {with}");
        }
        (_, Some(l)) if l.res != cy => {
            if l.tries.iter().any(|t| t.0 == cy) {
                let why = match w {
                    Some(Why::Gs) => "gs",
                    Some(Why::Align) => "align",
                    _ => "None",
                };
                out += &format!("colour {cy} tried: {why}");
            } else {
                out += &format!("it joined colour {} (newest first) before trying colour {cy}", l.res);
            }
        }
        _ => out += "?",
    }
    Ok((out, x, y, blockers))
}

/// Candidate single edits (lists of EDIT strings) for the focus elements.
pub fn model_edits(s: &Snapshot, res: &Res, wants: &[Want], focus: &BTreeSet<ElemId>) -> R<Vec<Vec<String>>> {
    let e = &s.elems;
    let mut cands: Vec<Vec<String>> = vec![];
    for &i in focus {
        let Some(x) = e.get(&i).filter(|x| !x.param) else { continue };
        let nm = format!("#{i}");
        for d in [-3, -2, -1, 1, 2, 3] {
            let u = x.uses + d;
            if u >= 1 {
                cands.push(vec![format!("uses:{nm}={u}")]);
                cands.push(vec![format!("uses:{nm}={u}^")]);
            }
        }
        let z = x.size;
        let sizes: BTreeSet<i64> = if z >= 8 { [z / 2, z * 2, z / 4].into() } else { [1, 2, 4, 8].into_iter().filter(|&n| n != z).collect() };
        for n in sizes {
            if n >= 1 {
                cands.push(vec![format!("size:{nm}={n}")]);
                cands.push(vec![format!("size:{nm}={n}^")]);
            }
        }
        if let Some(lg) = res.log.get(&i) {
            for (_, why) in &lg.tries {
                if let Why::Conf(m) = why {
                    cands.push(vec![format!("conf-:{nm},#{m}")]);
                }
            }
            if !lg.new {
                for &m in res.arena[lg.res].members.iter().take(6) {
                    if m != i {
                        cands.push(vec![format!("conf+:{nm},#{m}")]);
                    }
                }
            }
        }
    }
    let mdl = model_of(s);
    let lod = |a: ElemId, b: ElemId| mdl.lod.get(&a).is_some_and(|l| l.test(b as i64));
    let either = |a: ElemId, b: ElemId| lod(a, b) || lod(b, a);
    let order = s.base_order();
    let at = |i: ElemId| order.iter().position(|&j| j == i).unwrap_or(0);
    for w in wants {
        match w.kind {
            Kind::With(a, b) => {
                // join: every conflict between the later one and the other's colour
                let (x, y) = if at(a) > at(b) { (a, b) } else { (b, a) };
                let Some(cy) = colour_of(res, y) else { continue };
                let c = &res.arena[cy];
                let bl: Vec<ElemId> = c.members.iter().copied().filter(|&m| m != x && either(x, m)).collect();
                if !bl.is_empty() {
                    cands.push(bl.iter().map(|m| format!("conf-:#{x},#{m}")).collect());
                }
                // a bridge: Y's colour is too small for X (a colour admits at most twice its size) and only an element
                // between the two sizes, joining Y's colour first, makes it big enough. The original then has an
                // element we lack (a temporary or a local live where Y is): `add:` with Y's conflicts, and every
                // member of a newer colour that would take it first
                let csz = c.members.iter().filter(|&&m| at(m) < at(x)).filter_map(|m| e.get(m).map(|x| x.size)).max().unwrap_or(c.size);
                let over = s.f.rules().size_over_80;
                let xs = e.get(&x).map_or(0, |x| x.size);
                if xs > 2 * csz && !(over && xs > 0x80 && csz > 0x80) {
                    let mut z = (csz + 1).max((xs + 1) / 2);
                    if z <= 2 * csz {
                        z = align4(z);
                        let mut conf: BTreeSet<ElemId> = (0..order.len() as ElemId).filter(|&m| either(y, m)).collect();
                        for c2 in res.arena.iter().skip(cy + 1) {
                            if 2 * c2.size >= z || (over && z > 0x80 && c2.size > 0x80) {
                                conf.extend(c2.members.iter().copied());
                            }
                        }
                        let conf: Vec<String> = conf.into_iter().filter(|m| e.contains_key(m) && !c.members.contains(m))
                            .map(|m| format!("#{m}")).collect();
                        cands.push(vec![format!("add:bridge{z},{z},1,conf={}", conf.join(";"))]);
                    }
                }
            }
            Kind::Apart(a, b) => cands.push(vec![format!("conf+:#{a},#{b}")]),
            _ => {}
        }
    }
    let mut seen = HashSet::new();
    cands.retain(|c| seen.insert(c.clone()));
    Ok(cands)
}

#[derive(Clone, Debug)]
pub struct Row {
    pub score: Score,
    pub edits: Vec<String>,
    pub frame: Option<i64>,
}

fn two(x: &Score) -> (i64, i64) {
    (x[0], x[1])
}

fn best_first(rows: &mut [Row]) {
    rows.sort_by(|a, b| (b.score, -(b.edits.len() as i64)).cmp(&(a.score, -(a.edits.len() as i64))));
}

/// The base score and the best rows: the singles that meet more, the pairs of the `pool` best singles that change the
/// score and meet more than both, and (depth 3) the 10 best rows with one more edit of the pool.
#[allow(clippy::too_many_arguments)]
pub fn search(s: &Snapshot, res: &Res, ctx: &Ctx, cands: &[Vec<String>], frame0: Option<i64>, depth: i64, pool: usize,
              top: usize) -> (Score, Vec<Row>) {
    let base = ctx.score(&res.offs, frame0, &res.offs, &s.sizes());
    let run = |ed: Vec<String>| -> Option<Row> {
        let (r, e) = run_edits(s, &ed).ok()?;
        let frame = frame0.map(|f| f + (r.t - res.t));
        let sizes = e.elems.iter().map(|(i, x)| (*i, x.size)).collect();
        Some(Row { score: ctx.score(&r.offs, frame, &res.offs, &sizes), edits: ed, frame })
    };
    let mut singles: Vec<Row> = cands.par_iter().filter_map(|ed| run(ed.clone())).collect();
    singles.sort_by(|a, b| b.score.cmp(&a.score));
    let mut rows: Vec<Row> = singles.iter().filter(|x| two(&x.score) > two(&base)).cloned().collect();
    let pl: Vec<&Row> = singles.iter().filter(|x| two(&x.score) != two(&base)).take(pool).collect();
    if depth >= 2 {
        let pairs: Vec<(usize, usize)> = (0..pl.len()).flat_map(|a| (a + 1..pl.len()).map(move |b| (a, b))).collect();
        let got: Vec<Option<Row>> = pairs.par_iter().map(|&(a, b)| {
            let r = run(pl[a].edits.iter().chain(&pl[b].edits).cloned().collect())?;
            (two(&r.score) > two(&pl[a].score).max(two(&pl[b].score))).then_some(r)
        }).collect();
        rows.extend(got.into_iter().flatten());
    }
    best_first(&mut rows);
    if depth >= 3 {
        let mut more = vec![];
        for r0 in rows.iter().take(10) {
            for e3 in &pl {
                if r0.edits.contains(&e3.edits[0]) {
                    continue;
                }
                if let Some(r) = run(r0.edits.iter().chain(&e3.edits).cloned().collect()) {
                    if two(&r.score) > two(&r0.score) {
                        more.push(r);
                    }
                }
            }
        }
        rows.extend(more);
        best_first(&mut rows);
    }
    rows.truncate(top);
    (base, rows)
}
