//! The derived lines judged together: each kind is left out, then lines one by one, and what is closer without is dropped.
//! Kinds go downstream first (order, scratch, slot, colour, reg, the others): leaving out a later kind never invalidates the
//! names an earlier one derived. The lines left out are then tried in pairs.

use super::search::{Trial, Tried, Unit};
use super::{chain, Group, Pass};
use crate::job::{self, R};
use crate::options::Target;
use crate::record::Score;
use crate::run;
use c2force::directive::{Directive, OrderLine, RegLine, Web};
use c2force::log::What;
use c2force::sched::{hold_pairs, NotReady, Pred};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

/// A kind of at most this many derived lines is tried line by line (scratch: twice as many).
const PER_LINE: usize = 4;
const OUT: [Group; 6] = [Group::Order, Group::Scratch, Group::Slot, Group::Colour, Group::Reg, Group::Value];
const PAIRED: [Group; 6] = [Group::Reg, Group::Slot, Group::Colour, Group::Scratch, Group::Order, Group::Value];

type Lines = Vec<Directive>;

fn as_hold(d: &Directive) -> Directive {
    match d {
        Directive::Order(o) => OrderLine { hold: true, ..o.clone() }.into(),
        d => d.clone(),
    }
}
fn all_in(a: &[Directive], b: &[Directive]) -> bool {
    a.iter().all(|d| b.contains(d))
}
/// The lines with those of `d`'s kind put in the DLL's order.
fn sorted(lines: impl IntoIterator<Item = Directive>) -> Lines {
    let mut v: Lines = lines.into_iter().collect();
    v.sort_by_key(|d| Group::ALL.iter().position(|g| *g == Group::of(d)));
    v
}

/// The line gave the same code as leaving it out: the DLL kept c2's own choice.
fn idle(t: &Trial, d: &Directive) -> bool {
    let Some(n) = t.number(d) else { return false };
    let a = &t.c.answers;
    match Group::of(d) {
        Group::Reg => a.force.of(n).iter().all(|e| e.what != What::Applied),
        Group::Slot => a.slot.of(n).iter().all(|e| e.what != What::Applied),
        Group::Scratch => a.scratch.of(n).iter().all(|e| e.what == What::Refused),
        Group::Order => !a.order.of(n).iter().any(|e| matches!(e.what, What::Applied | What::Held)),
        _ => false,
    }
}

/// The pairs of a chain the compile refused: a node its DAG was not ready for.
fn not_ready(t: &Trial, d: &Directive) -> Vec<NotReady> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"not-ready \(lex \d+ waits on unissued lex ([\d,]+)").unwrap());
    let Some(n) = t.number(d) else { return vec![] };
    t.c.answers.order.of(n).iter().filter(|e| e.what == What::Refused).filter_map(|e| {
        let m = re.captures(e.why.as_deref()?)?;
        Some(NotReady { before: e.a?, after: e.b?, waits: m[1].split(',').filter_map(|x| x.parse().ok()).collect() })
    }).collect()
}

struct Check<'p, 'r, 'j> {
    p: &'p Pass<'r, 'j>,
    memo: RefCell<HashMap<Lines, Arc<Trial>>>,
    /// the lines so far, their compile, and the derived ones
    cur: Lines,
    best: Arc<Trial>,
    der: Lines,
    notes: Vec<(String, Vec<String>)>,
    stopped: Vec<String>,
}

impl Check<'_, '_, '_> {
    fn sc(&self) -> Score {
        self.best.sc
    }
    fn of(&self, g: Group) -> Lines {
        self.cur.iter().filter(|d| Group::of(d) == g).cloned().collect()
    }
    /// The derived lines of a kind that are still in.
    fn mine(&self, g: Group) -> Lines {
        self.der.iter().filter(|d| Group::of(d) == g && self.cur.contains(d)).cloned().collect()
    }
    fn trial(&self, lines: &Lines, what: &str) -> R<Arc<Trial>> {
        if let Some(t) = self.memo.borrow().get(lines) {
            return Ok(t.clone());
        }
        self.p.job.progress(&format!("check: {what}"));
        let t = Arc::new(self.p.trial("check", lines)?);
        self.memo.borrow_mut().insert(lines.clone(), t.clone());
        Ok(t)
    }
    /// These, compiled at once for the trials that follow.
    fn ahead(&self, sets: Vec<Lines>) -> R<()> {
        let mut todo: Vec<Lines> = vec![];
        for s in sets {
            if !self.memo.borrow().contains_key(&s) && !todo.contains(&s) {
                todo.push(s);
            }
        }
        if todo.len() < 2 || self.p.job.jobs < 2 || self.p.job.out_of_time() {
            return Ok(());
        }
        self.p.job.progress(&format!("check: {} trials at once", todo.len()));
        let p = self.p;
        let got = p.job.map(&todo, |l| p.trial("check", l))?;
        self.memo.borrow_mut().extend(todo.into_iter().zip(got.into_iter().map(Arc::new)));
        Ok(())
    }
    fn late(&mut self, what: impl Into<String>) -> bool {
        let over = self.p.job.out_of_time();
        if over {
            self.stopped.push(what.into());
        }
        over
    }
    fn take(&mut self, lines: Lines, t: Arc<Trial>) {
        (self.cur, self.best) = (lines, t);
    }
    fn without(&self, out: &[Directive]) -> Lines {
        self.cur.iter().filter(|d| !out.contains(d)).cloned().collect()
    }
    fn swapped(lines: &[Directive], from: &[Directive], to: &[Directive]) -> Lines {
        lines.iter().map(|d| from.iter().position(|x| x == d).map_or(d, |k| &to[k]).clone()).collect()
    }
    fn say(&self, s: String) {
        self.p.say(s)
    }

    /// A chain with a node before one it waits on: closed over the DAG, kept unless worse; else as `hold`.
    fn closed(&mut self, fixes: &[(Directive, Directive)], hold: bool, nohold: &str) -> R<()> {
        let (from, to): (Lines, Lines) = fixes.iter().filter(|f| self.cur.contains(&f.0)).cloned().unzip();
        if from.is_empty() {
            return Ok(());
        }
        let held: Lines = from.iter().map(as_hold).collect();
        let (a, b) = (Self::swapped(&self.cur, &from, &to), Self::swapped(&self.cur, &from, &held));
        self.ahead(if hold { vec![a.clone(), b.clone()] } else { vec![a.clone()] })?;
        if self.late("the closed order chains") {
            return Ok(());
        }
        let was = self.sc();
        let t = self.trial(&a, "the order chains closed over our DAG")?;
        let head = "# order chain(s) closed over the DAG predecessors they wait on";
        let shown = |c: &Self, to: &[Directive]| from.iter().zip(to).for_each(|(x, y)| c.say(format!("#   {x} -> {y}")));
        if t.sc <= was {
            self.say(format!("{head} (bdiff {} rdiff {} with the derived chains, {} {} closed):", was.bdiff, was.rdiff, t.sc.bdiff, t.sc.rdiff));
            shown(self, &to);
            self.der = Self::swapped(&self.der, &from, &to);
            self.take(a, t);
            return Ok(());
        }
        self.say(format!("{head}: worse (bdiff {} rdiff {} with the derived chains, {} {} closed), not used{}", was.bdiff, was.rdiff, t.sc.bdiff, t.sc.rdiff,
            if hold { "" } else { "; as hold: not tried (--target upstream4)" }));
        if !hold {
            self.notes.extend(held.iter().map(|d| (d.to_string(), vec![nohold.into()])));
        } else if !self.late("the closed chains as hold") {
            let t = self.trial(&b, "the order chains as hold")?;
            if t.sc < was {
                self.say(format!("# order chain(s) with a node before a predecessor it waits on, as hold (bdiff {} rdiff {} as order, {} {} as hold):", was.bdiff, was.rdiff, t.sc.bdiff, t.sc.rdiff));
                shown(self, &held);
                self.der = Self::swapped(&self.der, &from, &held);
                self.take(b, t);
            } else {
                self.say(format!("# the same chain(s) as hold: not better (bdiff {} rdiff {}), not used", t.sc.bdiff, t.sc.rdiff));
            }
        }
        Ok(())
    }

    /// The pairs of derived chains refused not-ready: hold lines for them, else the whole chain as hold.
    fn holds(&mut self, hold: bool, nohold: &str) -> R<()> {
        let refused: Vec<(Directive, Vec<NotReady>)> = self.mine(Group::Order).into_iter().map(|d| (d.clone(), not_ready(&self.best, &d))).filter(|x| !x.1.is_empty()).collect();
        if refused.is_empty() {
            return Ok(());
        }
        let own: Vec<(&OrderLine, &[NotReady])> = refused.iter().filter_map(|(d, n)| Some((chain(d)?, n.as_slice()))).collect();
        let regions = &self.p.regions;
        let pred = |r: i64| -> Option<Pred> { regions.iter().find(|x| x.region == r).map(|x| x.pred.clone()) };
        let pairs: Lines = hold_pairs(&own, pred).into_iter().map(Directive::from).collect();
        self.say(format!("# order pairs refused not-ready in the derived chains: {}", own.iter().map(|(o, n)| format!("r{} {}", o.region,
            n.iter().map(|p| format!("{}<{} (lex {} waits on {})", p.before, p.after, p.before, p.waits.iter().map(ToString::to_string).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(" ")))
            .collect::<Vec<_>>().join("; ")));
        if pairs.is_empty() {
            self.say("#   no hold line: every blocking node waits on the later node through our DAG (a real edge: `schedwant.py ... --dagdiff` names it)".into());
        }
        let region = |d: &Directive| chain(d).map(|o| (o.func.clone(), o.region));
        let whole: Lines = refused.iter().map(|x| &x.0).filter(|d| chain(d).is_some_and(|o| !o.hold) && pairs.iter().any(|h| region(h) == region(d))).cloned().collect();
        let held: Lines = whole.iter().map(as_hold).collect();
        let new: Lines = pairs.into_iter().filter(|h| !self.cur.contains(h)).collect();
        if !hold {
            let l: Lines = new.into_iter().chain(held).collect();
            if !l.is_empty() {
                self.say(format!("# hold lines for the refused pairs: not tried (--target upstream4 replays no hold): {}", super::search::text(&l)));
                self.notes.extend(l.iter().map(|h| (h.to_string(), vec![nohold.into()])));
            }
            return Ok(());
        }
        let mut ways = vec![];
        if !new.is_empty() {
            // (a hold line of a whole chain stands for its order line)
            let cur = self.cur.iter().filter(|d| !new.contains(&as_hold(d)));
            ways.push(("hold lines for the refused pairs", sorted(cur.chain(&new).cloned()), new));
        }
        if !whole.is_empty() {
            ways.push(("the refused chains as hold", Self::swapped(&self.cur, &whole, &held), held.clone()));
        }
        self.ahead(ways.iter().map(|w| w.1.clone()).collect())?;
        for (what, lines, added) in ways {
            if self.late(what) {
                continue;
            }
            let (was, t) = (self.sc(), self.trial(&lines, what)?);
            if t.sc.bdiff + t.sc.rdiff < was.bdiff + was.rdiff {
                self.say(format!("# {what}: bdiff {} rdiff {} -> {} {}, kept:", was.bdiff, was.rdiff, t.sc.bdiff, t.sc.rdiff));
                added.iter().for_each(|d| self.say(format!("#   {d}")));
                self.der = Self::swapped(&self.der, &whole, if added == held { &held } else { &whole });
                self.der.extend(added.into_iter().filter(|d| !held.contains(d)));
                self.take(lines, t);
                break;
            }
            self.say(format!("# {what}: not better (bdiff {} rdiff {} with them, {} {} without), not used", t.sc.bdiff, t.sc.rdiff, was.bdiff, was.rdiff));
        }
        Ok(())
    }

    /// Each of these lines left out in turn, and dropped when the code is closer without it. head: what the line is called;
    /// why: how its note begins.
    fn each(&mut self, lines: &[Directive], late: &str, head: &str, why: impl Fn(&Directive) -> String) -> R<()> {
        self.ahead(lines.iter().map(|d| self.without(std::slice::from_ref(d))).collect())?;
        for d in lines {
            if self.late(late) {
                break;
            }
            let less = self.without(std::slice::from_ref(d));
            let (was, t) = (self.sc(), self.trial(&less, &format!("without {d}"))?);
            if t.sc < was {
                let by = format!("(bdiff {} rdiff {} with it, {} {} without)", was.bdiff, was.rdiff, t.sc.bdiff, t.sc.rdiff);
                self.say(format!("# WARNING: the {head} line made the forced code worse {by}: dropped {d}"));
                self.notes.push((d.to_string(), vec![format!("{}made the forced code worse {by}", why(d))]));
                self.take(less, t);
            }
        }
        Ok(())
    }

    fn kinds(&mut self) -> R<()> {
        let live = |c: &Self, mine: &[Directive]| mine.iter().any(|d| !idle(&c.best, d));
        self.ahead(OUT.iter().map(|g| self.mine(*g)).filter(|m| live(self, m)).map(|m| self.without(&m)).collect())?;
        for g in OUT {
            let mine = self.mine(g);
            if mine.is_empty() {
                continue;
            }
            let name = g.name();
            if !live(self, &mine) {
                self.say(format!("# the derived {name} directive(s) did nothing in the forced compile (refused, not reached or c2's own choice): leaving them out gives the same code, not \
compiled again"));
                continue;
            }
            // what did nothing in the compile with all of them
            let still: Lines = mine.iter().filter(|d| idle(&self.best, d)).cloned().collect();
            if self.late(format!("leaving out the derived {name} directives")) {
                break;
            }
            let less = self.without(&mine);
            let (was, t) = (self.sc(), self.trial(&less, &format!("without the derived {name} directives"))?);
            if t.sc < was {
                let by = format!("(bdiff {} rdiff {} with them, {} {} without)", was.bdiff, was.rdiff, t.sc.bdiff, t.sc.rdiff);
                self.say(format!("# WARNING: the derived {name} directive(s) made the forced code worse {by}: dropped:"));
                for d in &mine {
                    self.say(format!("#   dropped  {d}"));
                    self.notes.push((d.to_string(), vec![format!("made the forced code worse with the other derived {name} lines {by}")]));
                }
                self.take(less, t);
                continue;
            }
            let few = match g {
                Group::Reg => false,
                Group::Scratch => (2..=2 * PER_LINE).contains(&mine.len()),
                _ => (2..=PER_LINE).contains(&mine.len()),
            };
            if few {
                // (a slot line refused in one layout can take effect in another)
                let l: Lines = mine.iter().filter(|d| g == Group::Slot || !still.contains(d)).cloned().collect();
                self.each(&l, &format!("leaving out each derived {name} line"), "derived", |_| String::new())?;
            }
            if g == Group::Reg {
                // a guess: every web of one name in the register it moves off (`VAR#1`, `VAR#2` ..)
                let name = |d: &Directive| job::web(d).filter(|w| w.nth.is_some()).map(|w| w.name.clone());
                let webs = |d: &Directive| name(d).map_or(0, |n| mine.iter().filter(|x| name(x).as_ref() == Some(&n)).count());
                let l: Lines = mine.iter().filter(|d| (2..=PER_LINE).contains(&webs(d)) && !still.contains(d)).cloned().collect();
                self.each(&l, "leaving out each guessed reg line", "guessed", |d| format!("a guess among the webs named {}, ", name(d).unwrap_or_default()))?;
            }
        }
        Ok(())
    }

    /// The derived lines left out, in pairs on top of what is kept.
    fn pairs(&mut self) -> R<()> {
        for g in PAIRED {
            let out: Vec<Unit> = self.der.iter().filter(|d| Group::of(d) == g && !self.cur.contains(d)).map(|d| vec![d.clone()]).collect();
            let partners = if g == Group::Reg { self.partners()? } else { vec![] };
            if out.len() < 2 && partners.is_empty() {
                continue;
            }
            if self.late(format!("the {} pair trials", g.name())) {
                break;
            }
            let cur = self.cur.clone();
            let with = |units: &[&Unit]| sorted(cur.iter().cloned().chain(units.iter().copied().flatten().filter(|d| !cur.contains(d)).cloned()));
            let p = self.p;
            let trial = |units: &[&Unit]| -> R<Tried> {
                let t = p.trial("check", &with(units))?;
                Ok(Tried { sc: t.sc, held: units.iter().map(|u| u.iter().all(|d| t.held(d))).collect() })
            };
            let kept = p.pairs(&format!("the derived {} lines left out", g.name()), &out, &partners, self.sc(), &trial, None)?.0;
            if !kept.is_empty() {
                let lines = with(&kept.iter().collect::<Vec<_>>());
                let t = self.trial(&lines, "the kept pairs")?;
                self.take(lines, t);
                let kept = kept.concat();
                self.notes.retain(|n| !kept.iter().any(|d| d.to_string() == n.0));
                self.der.extend(kept.into_iter().filter(|d| !all_in(std::slice::from_ref(d), &out.concat())));
            }
        }
        Ok(())
    }
    /// A derived register line refused because another web holds the register, with the line that gives that web the register
    /// the refused one kept.
    fn partners(&self) -> R<Vec<(Unit, Unit)>> {
        let f = run::pick(self.p.job, &self.best.c, &self.p.job.func, None)?;
        let Some(f) = f else { return Ok(vec![]) };
        let regs = self.of(Group::Reg);
        let named: Vec<&str> = regs.iter().filter_map(job::web).map(|w| w.name.as_str()).collect();
        let mut out: Vec<(Unit, Unit)> = vec![];
        for d in self.mine(Group::Reg) {
            let Some(n) = self.best.number(&d) else { continue };
            for e in self.best.c.answers.force.of(n) {
                let (Some(had), Some(want)) = (&e.had, &e.want) else { continue };
                if e.what != What::Refused || !e.why.as_deref().is_some_and(|w| w.starts_with("interferes")) || had == want {
                    continue;
                }
                let text = f.holder(e)?;
                let Some(who) = text.split_once(" holds it").map(|x| x.0).filter(|x| !x.contains(' ') && !named.contains(x)) else { continue };
                let (webs, _): (Vec<Web>, String) = f.targets(who, want)?;
                let (Some(var), Ok(reg)) = (webs.into_iter().next(), had.parse()) else { continue };
                let mv = (vec![d.clone()], vec![RegLine { func: self.p.fname.clone(), var, reg }.into()]);
                if !out.contains(&mv) {
                    out.push(mv);
                }
            }
        }
        Ok(out)
    }
}

impl Pass<'_, '_> {
    /// fixes: (a derived chain, the chain closed over our DAG).
    pub(super) fn check(&mut self, fixes: &[(Directive, Directive)]) -> R<()> {
        let hold = !matches!(self.a.target, Some(Target::Upstream4));
        let nohold = "not tried: upstream's replay (--target upstream4) has no hold; the chain stays an order line, kept only if it brings the code closer, and cut to the part that applies";
        let cur = self.all();
        self.job.progress("check: every derived directive");
        let best = Arc::new(self.trial("check", &cur)?);
        self.say(format!("# derived directives checked against leaving each kind out: with all of them bdiff {} rdiff {}", best.sc.bdiff, best.sc.rdiff));
        let mut c = Check { memo: RefCell::new([(cur.clone(), best.clone())].into()), cur, best, der: self.der.clone(), notes: vec![], stopped: vec![], p: self };
        c.closed(fixes, hold, nohold)?;
        c.holds(hold, nohold)?;
        let with_all = c.cur.clone();
        c.kinds()?;
        if c.cur != with_all {
            // a line that made the code worse can hide what a hold line gives: tried again without it
            c.holds(hold, nohold)?;
        }
        if self.a.pairs > 0 {
            c.pairs()?;
        }
        let Check { cur, der, notes, stopped, .. } = c;
        for g in Group::ALL {
            *self.group_mut(g) = cur.iter().filter(|d| Group::of(d) == g).cloned().collect();
        }
        self.der = der;
        // a line back in the set is not a dropped one
        self.notes.retain(|n| !cur.iter().any(|d| d.to_string() == n.0));
        self.notes.extend(notes);
        if !stopped.is_empty() {
            self.job.skip(&format!("checking the derived lines ({})", stopped.join("; ")));
        }
        Ok(())
    }
}
