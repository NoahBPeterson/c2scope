//! RegAssign's scratch picks, and Riscify's (cl 13.10), against the original's registers.

use super::search::{Cand, Rules, Unit};
use super::Pass;
use crate::job::R;
use c2force::directive::{Directive, Reg, RiscifyLine, ScratchLine, Temp};
use std::collections::{BTreeMap, HashMap, HashSet};
use trace::final_il::places;
use trace::scratch::{self, Extra, Target};
use trace::scratch_origin::riscify_calls;
use trace::scratch_phase::{orig_regs, Pick, Reading};
use trace::x86reg::Reg as Seen;

/// The rounds of the re-pins: each is one compile.
const ROUNDS: usize = 6;
const RISCIFY_CAP: usize = 6;

/// A register a trace names, as a directive has it.
pub(super) fn reg_of(r: Seen) -> R<Reg> {
    Ok(r.to_string().parse::<Reg>()?)
}
/// .. of the integer ones a line may ask for
fn general(r: Option<Seen>) -> Option<Reg> {
    r?.to_string().parse::<Reg>().ok().filter(|r| r.is_gpr32() && *r != Reg::ESP)
}

struct Read {
    n: usize,
    temp: Temp,
    ours: Option<Seen>,
    /// the original's register at the aligned instruction
    theirs: Reading,
}

fn other_call(a: &Unit, b: &Unit) -> bool {
    !matches!((&a[0], &b[0]), (Directive::Riscify(x), Directive::Riscify(y)) if x.k == y.k)
}

impl Pass<'_, '_> {
    /// The picks of the function's body on the compile with these lines, each under the name a `scratch` line gives it.
    fn picks(&self, name: &str, lines: &[Directive]) -> R<Vec<Read>> {
        let own = self.job.hooks.scratch.clone().ok_or_else(|| format!("c2 {}: no scratch hooks in the build table", self.job.build.id.as_str()))?;
        let n = own.len();
        let (log, asm) = self.traced(name, &[own, self.job.hooks.color.clone()].concat(), lines)?;
        let t = scratch::parse(&log, &self.fname, &Extra { color_at: Some(n), ..Default::default() }, Target::of(&self.job.table)?).map_err(|e| e.to_string())?;
        let final_il = t.final_il;
        let mut runs = t.runs;
        runs.retain(|r| !r.picks.is_empty());
        let Some(run) = runs.into_iter().rev().max_by_key(|r| r.picks.len()).filter(|_| !final_il.is_empty()) else { return Ok(vec![]) };
        let picks: Vec<Pick> = run.picks.iter().map(|p| Pick { n: p.n, tmp: p.tmp, instr: p.instr, text: p.text.clone(), reg: p.reg, rot: p.rot, block: 0, cls: None }).collect();
        let mut got = orig_regs(&picks, &places(&final_il), &self.sides(&asm)?, Some(&final_il)).by;
        let mut many: HashMap<i64, u32> = HashMap::new();
        picks.iter().filter_map(|p| p.tmp).for_each(|t| *many.entry(t).or_default() += 1);
        let mut seen: HashMap<i64, u32> = HashMap::new();
        Ok(picks.iter().filter_map(|p| {
            let t = p.tmp?;
            let k = seen.entry(t).or_default();
            *k += 1;
            let temp = Temp { key: u32::try_from(t).ok()?, nth: (many[&t] > 1).then_some(*k) };
            Some(Read { n: p.n, temp, ours: p.reg, theirs: got.remove(&p.n).unwrap_or(Reading::Gone) })
        }).collect())
    }
    fn pick_line(&self, temp: Temp, reg: Reg) -> Directive {
        ScratchLine { func: self.fname.clone(), temp, reg, keep: false }.into()
    }

    pub(super) fn scratch(&mut self) -> R<()> {
        let picks = self.picks("scratch", &self.all())?;
        let differ: Vec<(Directive, String)> = picks.iter().filter(|p| p.theirs.reg() != p.ours).filter_map(|p| {
            let why = p.theirs.why();
            let note = format!("pick {}: ours {}{}", p.n, p.ours.map_or("?".into(), |r| r.to_string()), if why.is_empty() { String::new() } else { format!(" ({why})") });
            Some((self.pick_line(p.temp, general(p.theirs.reg())?), note))
        }).collect();
        self.say(format!("# scratch directives derived from {} (c2scratch: the original's register per pick; {} picks, {} differ)", self.asm_vs, picks.len(), differ.len()));
        let mut any = false;
        for (d, note) in differ {
            if !self.avoided(&d) {
                self.say(format!("#   {d}   ({note})"));
                self.add(d);
                any = true;
            }
        }
        if any { self.steady(&picks) } else { Ok(()) }
    }

    /// A forced pick moves the rotation's cursor as a pick of its register would, so a later pick that was the original's can
    /// change: the earliest such pick is put back until none moved. The last round puts every one back.
    fn steady(&mut self, stock: &[Read]) -> R<()> {
        let mut good: BTreeMap<String, (Temp, Reg)> = BTreeMap::new();
        for p in stock.iter().filter(|p| p.ours.is_some() && p.theirs.reg() == p.ours) {
            if let Some(r) = general(p.ours) {
                good.entry(p.temp.to_string()).or_insert((p.temp, r));
            }
        }
        if good.is_empty() {
            return Ok(());
        }
        let mut have: HashSet<String> = self.set.scratch.iter().filter_map(|d| match d { Directive::Scratch(s) => Some(s.temp.to_string()), _ => None }).collect();
        let mut pins: Vec<Directive> = vec![];
        for round in 1..=ROUNDS {
            if self.job.out_of_time() {
                self.job.skip(&format!("the scratch cascade check (round {round})"));
                break;
            }
            let now = self.picks(&format!("cascade{round}"), &[self.all(), pins.clone()].concat())?;
            let moved: Vec<(&Read, Temp, Reg)> = now.iter().filter_map(|p| {
                let name = p.temp.to_string();
                let (t, r) = *good.get(&name)?;
                (!have.contains(&name) && general(p.ours) != Some(r)).then_some((p, t, r))
            }).collect();
            if moved.is_empty() {
                if !pins.is_empty() {
                    self.say(format!("# scratch cascade: a fixed point after {round} forced compile(s): no pick stock had right moved"));
                }
                break;
            }
            for (p, t, r) in moved.into_iter().take(if round == ROUNDS { usize::MAX } else { 1 }) {
                let d = self.pick_line(t, r);
                self.say(format!("#   {d}   (re-pinned: pick {}, stock {r} = the original's, {} once the lines before it are forced: they move the rotation cursor)", p.n,
                    p.ours.map_or("?".into(), |r| r.to_string())));
                have.insert(t.to_string());
                pins.push(d);
            }
        }
        for d in pins {
            if !self.avoided(&d) {
                self.add(d);
            }
        }
        Ok(())
    }

    /// The GetReg calls whose split the final code keeps in another register than the original's.
    pub(super) fn riscify(&mut self) -> R<()> {
        let given = self.all();
        let h = &self.job.hooks;
        let own = h.scratch.clone().unwrap_or_default();
        let hooks: Vec<String> = own.iter().chain(&h.color).chain(h.origin.iter().map(|o| &o.1)).cloned().collect();
        let (log, asm) = self.traced("riscify-trace", &hooks, &given)?;
        let (t, body) = scratch::parse(&log, &self.fname, &Extra::after(own.len(), h), Target::of(&self.job.table)?).map_err(|e| e.to_string())?.with_picks();
        let mut cands: Vec<Cand> = vec![];
        let mut kept = 0;
        if let Some(run) = body.map(|b| &t.runs[b]).filter(|_| !t.final_il.is_empty()) {
            let pos = places(&t.final_il);
            let calls: Vec<_> = riscify_calls(&run.origin, &pos, &t.final_il).into_iter().filter(|c| c.reg.is_some() && !c.made.is_empty() && c.off.is_some()).collect();
            kept = calls.len();
            // call n is the n-th GetReg event
            let picks: Vec<Pick> = calls.iter().map(|c| Pick { n: c.n, tmp: None, instr: run.origin.gr.get(c.n - 1).and_then(|g| g.tup), text: None, reg: c.reg, rot: false, block: 0, cls: None }).collect();
            let got = orig_regs(&picks, &pos, &self.sides(&asm)?, None).by;
            for c in &calls {
                let theirs = got.get(&c.n).and_then(Reading::reg);
                if let Some(r) = general(theirs).filter(|_| theirs != c.reg) {
                    cands.push(Cand::one(RiscifyLine { func: self.fname.clone(), k: c.n as u32, reg: Some(r) }));
                }
            }
        }
        cands.truncate(RISCIFY_CAP);
        if cands.is_empty() {
            self.say(format!("# riscify search: no GetReg call whose kept split has another register than the original's ({kept} split(s) kept in the final code)"));
            return Ok(());
        }
        let best = self.trial("riscify", &given)?.sc;
        self.say(format!("# riscify search: {} GetReg call(s) whose split has another register than the original's; with the other lines bdiff {} rdiff {}", cands.len(), best.bdiff, best.rdiff));
        for d in self.greedy("riscify search", "riscify", &given, best, &cands, &Rules { held: true, compat: Some(other_call), settles: None })? {
            if !self.avoided(&d) {
                self.add(d);
            }
        }
        Ok(())
    }
}
