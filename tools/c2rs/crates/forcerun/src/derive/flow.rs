//! The cross-block choices after allocation (`flow`), and the issue order per scheduling region (`order`).

use super::{chain, Group, Pass};
use crate::frames;
use crate::job::{self, Compiled, R};
use crate::record::Score;
use crate::report::DagDiff;
use crate::score;
use c2force::directive::{Directive, FlowLine, List, ListLine, OrderLine};
use c2force::flow::{candidates, Flip, Lines};
use c2force::log::FlowSite;
use c2force::sched::{derive_orders, remap_orders, Chain, Pred, Texts, Wanted};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

/// schedwant's reading of one region of a compile.
#[derive(Clone, Deserialize)]
pub(super) struct Region {
    pub region: i64,
    /// lex number -> the instruction
    texts: Texts,
    issued: Vec<i64>,
    want: Option<Vec<i64>>,
    how: String,
    pub pred: Pred,
    /// what our DAG says of the original's order
    pub diff: Option<DagDiff>,
}

/// The flow lines so far, the order chains as named under them, and their compile.
struct State {
    flow: Vec<Directive>,
    order: Vec<Directive>,
    c: Compiled,
    best: Score,
    /// the chains' regions, once a trial moved them
    regions: Option<Vec<(i64, Texts)>>,
}

fn text(f: &[FlowLine]) -> String {
    f.iter().map(|l| Directive::from(l.clone()).to_string()).collect::<Vec<_>>().join("; ")
}

impl Pass<'_, '_> {
    fn flowed(&self, name: &str, flow: &[Directive], order: &[Directive]) -> R<(Compiled, Score)> {
        let mut set = self.set.clone();
        set.flow = flow.to_vec();
        let c = self.job.compile(&format!("flow/{name}"), Some(&set.with_all(&[&self.lines(&[Group::Reg, Group::Slot, Group::Scratch, Group::Colour, Group::Value]), order].concat())))?;
        let sc = self.judge(&job::listing(&c.asm, &self.fname)?);
        Ok((c, sc))
    }
    fn regions_under(&mut self, name: &str, flow: &[Directive]) -> R<Vec<(i64, Texts)>> {
        let was = std::mem::replace(&mut self.set.flow, flow.to_vec());
        let lines = self.lines(&[Group::Reg, Group::Slot, Group::Scratch, Group::Colour, Group::Value]);
        let r = self.ask::<Vec<Region>>("sched", &format!("flow/{name}"), &lines, false, false);
        self.set.flow = was;
        Ok(r?.into_iter().map(|r| (r.region, r.texts)).collect())
    }

    /// The flips of c2's own choices, nearest the code that differs first, each one compile on top of the ones kept: kept when
    /// bdiff + rdiff drops. A kept flip that moves the scheduling regions renames the order chains.
    pub(super) fn flow(&mut self) -> R<()> {
        let t0 = Instant::now();
        let used = |t0: Instant| t0.elapsed().as_secs();
        let cap = self.a.flow_cap;
        let left = self.seconds_left().map(|s| s.max(1.0) as u64);
        let budget = [self.a.flow_time.filter(|t| *t > 0), left].into_iter().flatten().min();
        let real: Vec<Directive> = self.set.flow.iter().filter(|d| matches!(d, Directive::Flow(_))).cloned().collect();
        let lists: Vec<Directive> = self.set.flow.iter().filter(|d| !matches!(d, Directive::Flow(_) | Directive::List(_))).cloned().collect();
        let log: Directive = ListLine { func: self.fname.clone(), what: List::Flow }.into();
        let start = [real, lists].concat();
        let (c, best) = self.flowed("log", &[&start[..], &[log]].concat(), &self.set.order)?;
        let sites: Vec<FlowSite> = c.answers.flowsites.iter().filter(|s| frames::own(&s.0, &self.fname)).cloned().collect();
        let have = |f: &Flip| f.lines.first().is_some_and(|x| start.iter().any(|d| matches!(d, Directive::Flow(y) if (y.kind, &y.site) == (x.kind, &x.site))));
        let mut flips: Vec<(Option<i64>, Flip)> = candidates(&self.fname, &sites)?.into_iter().filter(|f| !have(f)).map(|f| (None, f)).collect();
        // the distance of each from the nearest differing instruction
        let l = job::listing(&c.asm, &self.fname)?;
        let (of, base) = super::ahead::source_lines(&c.asm, &self.fname)?;
        let (keys, bad) = score::differing(&l, &self.orig);
        if of.len() == keys.len() && !bad.is_empty() {
            let at = Lines { of, base, keys, bad };
            flips.iter_mut().for_each(|f| f.0 = at.distance(&f.1));
            flips.sort_by_key(|f| (f.0.is_none(), f.0));
        }
        let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
        sites.iter().for_each(|s| *kinds.entry(&s.1).or_default() += 1);
        self.say(format!("# flow sites c2 met in {}: {} ({}); {} candidate flip(s), nearest the differing code first; at most {cap} compile(s){}", self.fname, sites.len(),
            if kinds.is_empty() { "none".into() } else { kinds.iter().map(|(k, n)| format!("{n} {k}")).collect::<Vec<_>>().join(", ") }, flips.len(), budget.map_or(String::new(), |b| format!(", {b} s"))));
        self.say(format!("#   with the given lines: bdiff {} rdiff {}", best.bdiff, best.rdiff));
        let picks = |c: &Compiled| -> BTreeMap<(String, i64), usize> { c.answers.picks.iter().map(|p| ((p.0.clone(), p.1), p.2.len())).collect() };
        let at = |d: Option<i64>| d.map_or("?".into(), |d| format!("{d} from a difference"));
        let mut st = State { flow: start, order: self.set.order.clone(), c, best, regions: None };
        let (mut tried, mut stop) = (0, None::<String>);
        let mut rest: Vec<(Vec<FlowLine>, Option<i64>)> = vec![];
        for (dist, f) in flips {
            let new: Vec<FlowLine> = f.lines.into_iter().filter(|x| !st.flow.contains(&x.clone().into())).collect();
            if new.is_empty() {
                continue;
            }
            if stop.is_none() && tried >= cap {
                stop = Some(format!("the cap of {cap} compiles"));
            } else if let (None, Some(b)) = (&stop, budget.filter(|b| used(t0) > *b)) {
                stop = Some(format!("the time budget of {b} s ({} s used)", used(t0)));
            }
            if stop.is_some() {
                rest.push((new, dist));
                continue;
            }
            tried += 1;
            let flow: Vec<Directive> = st.flow.iter().cloned().chain(new.iter().cloned().map(Directive::from)).collect();
            let (mut c, mut sc) = self.flowed(&format!("t{tried}"), &flow, &st.order)?;
            let (mut order, mut said) = (st.order.clone(), vec![]);
            if !order.is_empty() && picks(&c) != picks(&st.c) {
                if st.regions.is_none() {
                    st.regions = Some(self.regions_under(&format!("rb{tried}"), &st.flow)?);
                }
                let after = self.regions_under(&format!("ra{tried}"), &flow)?;
                let own: Vec<OrderLine> = order.iter().filter_map(chain).cloned().collect();
                let r = remap_orders(&own, st.regions.as_deref().unwrap_or(&[]), &after);
                let now: Vec<Directive> = r.lines.into_iter().map(Directive::from).collect();
                said = r.said;
                if now != order {
                    let (c2, sc2) = self.flowed(&format!("t{tried}r"), &flow, &now)?;
                    self.say(format!("#   ({} moves the order regions: scored again with the chains renamed: bdiff {} rdiff {} -> {} {})", text(&new), sc.bdiff, sc.rdiff, sc2.bdiff, sc2.rdiff));
                    (c, sc, order) = (c2, sc2, now);
                }
            }
            let far = dist.map_or(String::new(), |_| format!(", {}", at(dist)));
            let b = st.best;
            if sc.bdiff + sc.rdiff < b.bdiff + b.rdiff {
                self.say(format!("#   {}   ({}{far}: bdiff {} rdiff {} -> {} {}, kept)", text(&new), f.why, b.bdiff, b.rdiff, sc.bdiff, sc.rdiff));
                said.iter().for_each(|s| self.say(s));
                st = State { flow, order, c, best: sc, regions: None };
                if sc.bdiff == 0 {
                    stop = Some("bdiff 0".into());
                }
            } else {
                self.say(format!("#   tried {} ({}{far}): bdiff {} rdiff {}, not kept", text(&new), f.why, sc.bdiff, sc.rdiff));
            }
        }
        if let Some(why) = stop.filter(|_| !rest.is_empty()) {
            let show = |l: &[FlowLine]| l.iter().map(|x| format!("{} {} {}", x.kind.name(), x.site, if x.on { "on" } else { "off" })).collect::<Vec<_>>().join(" + ");
            self.say(format!("# flow: {} candidate(s) not tried (stopped at {why}; {tried} tried, {} s), nearest first: {}{}", rest.len(), used(t0),
                rest.iter().take(8).map(|(l, d)| format!("{} ({})", show(l), at(*d))).collect::<Vec<_>>().join("; "), if rest.len() > 8 { "; ..." } else { "" }));
        }
        // the renamed chains stay derived ones
        for (old, new) in self.set.order.iter().zip(&st.order).filter(|_| self.set.order.len() == st.order.len()) {
            self.der.iter_mut().filter(|d| *d == old).for_each(|d| *d = new.clone());
        }
        self.der.retain(|d| Group::of(d) != Group::Order || st.order.contains(d));
        (self.set.flow, self.set.order) = (st.flow, st.order);
        Ok(())
    }

    fn chains(regions: &[Region]) -> Vec<Chain> {
        let r: Vec<Wanted> = regions.iter().map(|r| Wanted { region: r.region, issued: r.issued.clone(), want: r.want.clone(), how: r.how.clone(), pred: Some(r.pred.clone()) }).collect();
        derive_orders(&r)
    }
    /// The original's issue order per region, read on a compile with the other kinds forced. -> the derived chains that put a
    /// node before one it waits on, with each closed over our DAG
    pub(super) fn order(&mut self) -> R<Vec<(Directive, Directive)>> {
        let regions: Vec<Region> = self.ask("sched", "sched", &self.all(), true, false)?;
        let mut got = Self::chains(&regions);
        self.say(format!("# order directives derived from {} (schedwant: the original's issue order per region; {} regions, {} differ, {} not located)", self.asm_vs, regions.len(), got.len(),
            regions.iter().filter(|r| r.want.is_none()).count()));
        self.regions = regions;
        let fname = self.fname.clone();
        let region = |d: &Directive| chain(d).filter(|o| frames::own(&o.func, &fname)).map(|o| i64::from(o.region));
        // a second round keeps the given chain of a region
        let mut have: BTreeSet<i64> = self.set.order.iter().filter_map(region).collect();
        let stale: BTreeSet<i64> = got.iter().map(|c| c.region).filter(|r| self.a.revise && have.contains(r)).collect();
        if !stale.is_empty() {
            // a given chain whose region still differs with it forced was derived on other code: derived again without it
            let (old, rest): (Vec<Directive>, Vec<Directive>) = std::mem::take(&mut self.set.order).into_iter().partition(|d| region(d).is_some_and(|r| stale.contains(&r)));
            self.set.order = rest;
            let again: Vec<Region> = self.ask("sched", "sched-revise", &self.all(), true, false)?;
            let mut new: HashMap<i64, Chain> = Self::chains(&again).into_iter().map(|c| (c.region, c)).collect();
            for d in &old {
                let r = region(d).unwrap_or(-1);
                let why = format!("replaced (--revise): region {r} still differs from the original with it forced; {}",
                    if new.contains_key(&r) { "the chain derived without it is used" } else { "without it c2's own order is the original's" });
                self.say(format!("#   {d}: {why}"));
                self.notes.push((d.to_string(), vec![why]));
            }
            self.der.retain(|d| !old.contains(d));
            have.retain(|r| !stale.contains(r));
            got.retain(|c| !stale.contains(&c.region));
            got.extend(stale.iter().filter_map(|r| new.remove(r)));
            for r in again.into_iter().filter(|r| stale.contains(&r.region)) {
                match self.regions.iter_mut().find(|x| x.region == r.region) {
                    Some(x) => *x = r,
                    None => self.regions.push(r),
                }
            }
        }
        let line = |region: i64, c: &[i64]| -> Directive { OrderLine { func: fname.clone(), region: region as u32, chain: c.iter().map(|x| *x as u32).collect(), hold: false }.into() };
        let mut fixes = vec![];
        for c in got {
            let d = line(c.region, &c.chain);
            if have.contains(&c.region) || self.avoided(&d) {
                continue;
            }
            self.say(format!("#   {d}   ({})", c.how));
            if let Some((closed, waits)) = &c.closed {
                let to = line(c.region, closed);
                let ints = |v: &[i64]| v.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
                self.say(format!("#     not-ready in our DAG: {}; closed over them: {to}", waits.iter().map(|(x, on)| format!("lex {x} waits on {} (after it in the chain)", ints(on))).collect::<Vec<_>>().join("; ")));
                fixes.push((d.clone(), to));
            }
            self.add(d);
        }
        Ok(fixes)
    }
}
