//! Values on the x87 stack or in memory (`fpreg`), and values the original keeps in memory (`spill`): searches on top of
//! every other kind, since the original's listing does not name them.

use super::search::{Cand, Rules, Unit};
use super::{Group, Pass};
use crate::job::{self, R};
use c2force::directive::{Directive, SpillLine, Web};
use c2force::votes;
use std::collections::{BTreeMap, HashSet};
use trace::final_il::regs_name;
use trace::regmap::{align, final_ops, Asm};
use trace::regs::Outcome;

const FPREG_CAP: usize = 12;
const SPILL_CAP: usize = 6;

fn other_name(a: &Unit, b: &Unit) -> bool {
    job::web(&a[0]) != job::web(&b[0])
}
fn same_base(a: &Unit, b: &Unit) -> bool {
    job::web(&a[0]).map(|w| &w.name) == job::web(&b[0]).map(|w| &w.name)
}

impl Pass<'_, '_> {
    /// Every x87 value c2 did not keep on the stack as `st`, then each it kept as `mem`.
    pub(super) fn fpreg(&mut self) -> R<()> {
        let all = self.base.fp_candidates(&self.fname)?;
        let (st, mem): (Vec<_>, Vec<_>) = all.into_iter().partition(|f| f.stack);
        let names = |v: &[c2force::directive::FpregLine]| if v.is_empty() { "-".into() } else { v.iter().take(FPREG_CAP).map(|f| f.var.to_string()).collect::<Vec<_>>().join(" ") };
        if st.is_empty() && mem.is_empty() {
            self.say("# fpreg search: no x87 value to try (none c2 left off the stack or kept there)");
            return Ok(());
        }
        let given = self.all();
        let best = self.trial("fpreg", &given)?.sc;
        self.say(format!("# fpreg search: {} x87 value(s) c2 left off the stack or cut (st: {}), {} it kept there (mem: {}); with the other kinds bdiff {} rdiff {}", st.len(), names(&st),
            mem.len(), names(&mem), best.bdiff, best.rdiff));
        // the plain name kept covers VAR#k: one line per value
        let cands: Vec<Cand> = st.into_iter().take(FPREG_CAP).chain(mem.into_iter().take(FPREG_CAP))
            .map(|f| Cand { key: Some(f.var.to_string()), need: Some(f.var.name.clone()), ..Cand::one(f) }).collect();
        let have: HashSet<Web> = self.set.value.iter().filter(|d| matches!(d, Directive::Fpreg(_))).filter_map(job::web).cloned().collect();
        for d in self.greedy("fpreg search", "fpreg", &given, best, &cands, &Rules { held: false, compat: Some(other_name), settles: Some(same_base) })? {
            if !job::web(&d).is_some_and(|w| have.contains(w)) && !self.avoided(&d) {
                self.add(d);
            }
        }
        Ok(())
    }

    /// The values the original reads from memory where ours has a register, those with more memory than register votes first.
    /// One it keeps in a register for a stretch has more register votes, and a whole spill can still be closer.
    pub(super) fn spill(&mut self) -> R<()> {
        let m = self.regmap()?;
        let rows = |v: Vec<Asm>| -> Vec<(String, String)> { v.into_iter().map(|x| (x.0, x.1)).collect() };
        let ours: Vec<Asm> = m.sides.listing.iter().map(|x| Asm::of(&x.1).norm()).collect();
        let orig: Vec<Asm> = m.sides.orig.iter().map(Asm::norm).collect();
        let pairs: Vec<(usize, usize, i64)> = align(&ours, &orig).into_iter().map(|(i, j)| (i, j, m.sides.listing[i].0)).collect();
        let ops: BTreeMap<i64, Vec<(String, String)>> = final_ops(&m.final_il).into_iter().map(|(o, l)| (o, l.into_iter().map(|(r, v)| (r.to_string(), regs_name(&v))).collect())).collect();
        let seen = if m.final_il.is_empty() { vec![] } else { votes::spill(&rows(ours), &rows(orig), &ops, &pairs) };
        let kept: HashSet<&str> = self.base.f.rows.iter().filter(|r| matches!(r.out, Some(Outcome::Register(_) | Outcome::Fp(_)))).map(|r| r.name.as_str()).collect();
        let mut cands: Vec<&(String, u64, u64)> = seen.iter().filter(|v| kept.contains(v.0.as_str()) && v.1 > 0).collect();
        cands.sort_by_key(|v| (v.1 <= v.2, std::cmp::Reverse(v.1), v.2, &v.0));
        let shown = |v: &[&(String, u64, u64)]| if v.is_empty() { "-".into() } else { v.iter().map(|x| format!("{}:{}/{}", x.0, x.1, x.2)).collect::<Vec<_>>().join(" ") };
        if cands.is_empty() {
            let mut all: Vec<_> = seen.iter().collect();
            all.sort();
            all.truncate(8);
            self.say(format!("# spill search: no value the original keeps in memory where we have a register (memory/register votes: {})", shown(&all)));
            return Ok(());
        }
        let n = cands.len();
        cands.truncate(SPILL_CAP);
        let given = self.all();
        let best = self.trial("spill", &given)?.sc;
        self.say(format!("# spill search: {n} value(s) the original keeps in memory where we have a register (memory/register votes: {}); with the other kinds bdiff {} rdiff {}", shown(&cands),
            best.bdiff, best.rdiff));
        let cands: Vec<Cand> = cands.iter().map(|v| Cand::one(SpillLine { func: self.fname.clone(), var: Web::all(&v.0) })).collect();
        for d in self.greedy("spill search", "spill", &given, best, &cands, &Rules { held: false, compat: None, settles: None })? {
            let var = job::web(&d).cloned();
            let had = self.group(Group::Value).iter().any(|x| matches!(x, Directive::Spill(_) | Directive::Unspill(_)) && job::web(x) == var.as_ref());
            if !had && !self.avoided(&d) {
                self.set.reg.retain(|x| job::web(x) != var.as_ref());        // its reg line would never be reached
                self.add(d);
            }
        }
        Ok(())
    }
}
