//! The searches a derive is made of: a candidate is one or more lines, a trial one forced compile, and a candidate is kept
//! when the code comes closer to the original. Nothing is tried past the --budget deadline.

use super::Pass;
use crate::job::{self, Compiled, Job, R};
use crate::record::Score;
use c2force::directive::Directive;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

/// The lines of one move.
pub type Unit = Vec<Directive>;

pub fn text(u: &[Directive]) -> String {
    u.iter().map(Directive::to_string).collect::<Vec<_>>().join("; ")
}

/// A forced compile and how far its code is from the original's.
pub struct Trial {
    pub sc: Score,
    pub c: Compiled,
    lines: Vec<Directive>,
}

impl Trial {
    /// The DLL's number of a line.
    pub fn number(&self, d: &Directive) -> Option<usize> {
        self.lines.iter().position(|x| x == d).map(|k| self.c.number[k])
    }
    /// The line took effect, or c2 chooses so itself.
    pub fn held(&self, d: &Directive) -> bool {
        self.number(d).is_some_and(|n| self.c.answers.held(n, true))
    }
}

/// A search's candidate.
pub struct Cand {
    pub lines: Unit,
    /// where it comes from
    pub note: String,
    /// a candidate whose `need` is the `key` of a kept one is not tried
    pub key: Option<String>,
    pub need: Option<String>,
}

impl Cand {
    pub fn one(d: impl Into<Directive>) -> Cand {
        Cand { lines: vec![d.into()], note: String::new(), key: None, need: None }
    }
    pub fn noted(d: impl Into<Directive>, note: String) -> Cand {
        Cand { note, ..Cand::one(d) }
    }
}

pub type Test = fn(&Unit, &Unit) -> bool;

/// What a greedy search takes besides its candidates.
pub struct Rules {
    /// a kept line must have applied
    pub held: bool,
    /// two moves that can stand together
    pub compat: Option<Test>,
    /// a kept move that settles a left-out one: the pair stage does not try it again
    pub settles: Option<Test>,
}

/// What a trial of several moves gave: the score, and for each move whether all its lines held.
#[derive(Clone)]
pub struct Tried {
    pub sc: Score,
    pub held: Vec<bool>,
}

/// The items in order, `jobs` evaluated at once on the state so far. After a kept item the rest of its batch is evaluated
/// again, so the result is the one-by-one one. eval: None: out of time. -> an item was left out for the time.
pub fn scan<S: Sync, T: Sync, U: Send>(job: &Job, items: &[T], st: &mut S, eval: impl Fn(&S, &T) -> R<U> + Sync, take: impl FnMut(&mut S, &T, U) -> R<bool>) -> R<bool> {
    in_batches(job.jobs, &|| job.out_of_time(), items, st, eval, take)
}

pub(crate) fn in_batches<S: Sync, T: Sync, U: Send>(jobs: usize, out_of_time: &(dyn std::ops::Fn() -> bool + Sync), items: &[T], st: &mut S, eval: impl Fn(&S, &T) -> R<U> + Sync,
    mut take: impl FnMut(&mut S, &T, U) -> R<bool>) -> R<bool> {
    let late = AtomicBool::new(false);
    let mut i = 0;
    while i < items.len() {
        let batch = &items[i..items.len().min(i + jobs.max(1))];
        let s = &*st;
        let got = crate::job::parallel(jobs, batch, |x| {
            if out_of_time() {
                late.store(true, Ordering::Relaxed);
                return Ok(None);
            }
            eval(s, x).map(Some)
        })?;
        for (x, u) in batch.iter().zip(got) {
            i += 1;
            if let Some(u) = u {
                if take(st, x, u)? {
                    break;
                }
            }
        }
    }
    Ok(late.into_inner())
}

/// How many pair trials one search may compile.
const PAIR_CAP: usize = 16;

enum End {
    Cap,
    Budget,
}

impl Pass<'_, '_> {
    /// (bdiff, rdiff) of a listing: the whole function's, or region by region.
    pub fn judge(&self, l: &neartriage::listing::Listing) -> Score {
        match &self.scorer {
            Some(r) => r.score(l),
            None => crate::score::score(l, &self.orig),
        }
    }
    /// A compile with these lines (and the run's inline, dest and flow lines).
    pub fn trial(&self, dir: &str, lines: &[Directive]) -> R<Trial> {
        let n = self.count.fetch_add(1, Ordering::Relaxed) + 1;
        let c = self.job.compile(&format!("{dir}/t{n}"), Some(&self.set.with_all(lines)))?;
        Ok(Trial { sc: self.judge(&job::listing(&c.asm, &self.fname)?), c, lines: lines.to_vec() })
    }

    /// Each candidate on top of `given` and the ones kept so far, then the left-out ones in pairs. -> the lines kept.
    pub fn greedy(&self, what: &str, dir: &str, given: &[Directive], best: Score, cands: &[Cand], rules: &Rules) -> R<Vec<Directive>> {
        struct State {
            best: Score,
            kept: Vec<Unit>,
            keys: Vec<String>,
            alone: Vec<(Score, Unit)>,
        }
        let mut st = State { best, kept: vec![], keys: vec![], alone: vec![] };
        let on = |kept: &[Unit], more: &[&Unit]| -> Vec<Directive> { given.iter().chain(kept.iter().flatten()).chain(more.iter().copied().flatten()).cloned().collect() };
        let late = scan(self.job, cands, &mut st, |st, c| {
            if c.need.as_ref().is_some_and(|n| st.keys.contains(n)) {
                return Ok(None);
            }
            self.trial(dir, &on(&st.kept, &[&c.lines])).map(Some)
        }, |st, c, t| {
            let Some(t) = t else { return Ok(false) };
            let note = if c.note.is_empty() { String::new() } else { format!("{}; ", c.note) };
            if t.sc < st.best && (!rules.held || c.lines.iter().all(|d| t.held(d))) {
                self.say(format!("#   {}   ({note}bdiff {} rdiff {})", text(&c.lines), t.sc.bdiff, t.sc.rdiff));
                st.best = t.sc;
                st.kept.push(c.lines.clone());
                st.keys.extend(c.key.clone());
                return Ok(true);
            }
            if !note.is_empty() {
                self.say(format!("#   not kept: {}   ({note}bdiff {} rdiff {})", text(&c.lines), t.sc.bdiff, t.sc.rdiff));
            }
            st.alone.push((t.sc, c.lines.clone()));
            Ok(false)
        })?;
        if late {
            self.job.skip(&format!("the rest of the {what}"));
        }
        let mut kept = st.kept;
        st.alone.sort_by_key(|x| x.0);
        let left: Vec<Unit> = st.alone.into_iter().map(|x| x.1).filter(|u| !rules.settles.is_some_and(|f| kept.iter().any(|k| f(k, u)))).collect();
        let pair = |units: &[&Unit]| -> R<Tried> {
            let t = self.trial(dir, &on(&kept, units))?;
            Ok(Tried { sc: t.sc, held: units.iter().map(|u| u.iter().all(|d| t.held(d))).collect() })
        };
        let more = self.pairs(what, &left, &[], st.best, &pair, rules.compat)?.0;
        kept.extend(more);
        Ok(kept.concat())
    }

    /// The moves of one search that only help together. cands: the moves it did not keep, best first; partners: pairs tried
    /// before the others (a refused move with the move of the value that holds its register); trial: the kept moves plus
    /// these. A pair is kept when both moves held and the code is closer; each is then tried alone, and kept alone when that
    /// is as close. -> (the moves kept, the best score)
    pub fn pairs(&self, what: &str, cands: &[Unit], partners: &[(Unit, Unit)], mut best: Score, trial: &(dyn Fn(&[&Unit]) -> R<Tried> + Sync), compat: Option<Test>) -> R<(Vec<Unit>, Score)> {
        if self.a.pairs == 0 || best == (Score { bdiff: 0, rdiff: 0 }) {
            return Ok((vec![], best));
        }
        let fits = |a: &Unit, b: &Unit| compat.is_none_or(|f| f(a, b));
        let pool = &cands[..cands.len().min(self.a.pairs)];
        let mut pairs: Vec<(&Unit, &Unit)> = partners.iter().map(|p| (&p.0, &p.1)).collect();
        for (i, a) in pool.iter().enumerate() {
            for b in &pool[i + 1..] {
                if !pairs.contains(&(a, b)) && !pairs.contains(&(b, a)) && fits(a, b) {
                    pairs.push((a, b));
                }
            }
        }
        if pairs.is_empty() {
            return Ok((vec![], best));
        }
        let mut added: Vec<Unit> = vec![];
        let mut done: HashMap<Vec<Unit>, Tried> = HashMap::new();
        let mut ahead: HashMap<Vec<Unit>, Tried> = HashMap::new();
        let mut tried = 0;
        let mut end = None;
        let list = |added: &[Unit], more: &[&Unit]| -> Vec<Unit> { added.iter().chain(more.iter().copied()).cloned().collect() };
        let run = |units: Vec<Unit>, from: usize, tried: &mut usize, done: &mut HashMap<Vec<Unit>, Tried>, ahead: &mut HashMap<Vec<Unit>, Tried>| -> R<Result<Tried, End>> {
            if let Some(t) = done.get(&units) {
                return Ok(Ok(t.clone()));
            }
            if *tried >= PAIR_CAP {
                return Ok(Err(End::Cap));
            }
            if self.job.out_of_time() {
                return Ok(Err(End::Budget));
            }
            *tried += 1;
            self.job.progress(&format!("pair trial {tried} ({what}): {}", units[from..].iter().map(|u| text(u)).collect::<Vec<_>>().join(" + ")));
            let t = match ahead.remove(&units) {
                Some(t) => t,
                None => trial(&units.iter().collect::<Vec<_>>())?,
            };
            done.insert(units, t.clone());
            Ok(Ok(t))
        };
        for at in 0..pairs.len() {
            let useless = |p: &(&Unit, &Unit), added: &[Unit]| added.iter().any(|x| x == p.0 || x == p.1 || !fits(x, p.0) || !fits(x, p.1));
            let (a, b) = pairs[at];
            if useless(&pairs[at], &added) {
                continue;
            }
            let units = list(&added, &[a, b]);
            if self.job.jobs > 1 && !ahead.contains_key(&units) && !done.contains_key(&units) {
                // the pair trials the loop reaches next, compiled together
                let mut todo: Vec<Vec<Unit>> = vec![];
                for p in &pairs[at..] {
                    if todo.len() >= self.job.jobs || tried + todo.len() >= PAIR_CAP {
                        break;
                    }
                    let u = list(&added, &[p.0, p.1]);
                    if !useless(p, &added) && !done.contains_key(&u) && !ahead.contains_key(&u) && !todo.contains(&u) {
                        todo.push(u);
                    }
                }
                if todo.len() > 1 && !self.job.out_of_time() {
                    let got = self.job.map(&todo, |u| trial(&u.iter().collect::<Vec<_>>()))?;
                    ahead.extend(todo.into_iter().zip(got));
                }
            }
            let t = match run(units, added.len(), &mut tried, &mut done, &mut ahead)? {
                Ok(t) => t,
                Err(e) => {
                    end = Some(e);
                    break;
                }
            };
            if t.sc >= best || !t.held[added.len()..].iter().all(|h| *h) {
                continue;
            }
            let (mut keep, mut sc, mut alone) = (vec![a.clone(), b.clone()], t.sc, String::new());
            for u in [a, b] {
                if let Ok(one) = run(list(&added, &[u]), added.len(), &mut tried, &mut done, &mut ahead)? {
                    if one.sc <= sc && one.held.last() == Some(&true) {
                        alone = format!(" (of the pair {} + {}, this one alone is as close)", text(a), text(b));
                        (keep, sc) = (vec![u.clone()], one.sc);
                        break;
                    }
                }
            }
            self.say(format!("# pair kept ({what}): {} (bdiff {} rdiff {} -> bdiff {} rdiff {}){alone}", keep.iter().map(|u| text(u)).collect::<Vec<_>>().join(" + "), best.bdiff, best.rdiff,
                sc.bdiff, sc.rdiff));
            added.extend(keep);
            ahead.clear();
            best = sc;
        }
        {
            let mut p = self.pairs.lock().unwrap();
            p.stages += 1;
            p.tried += tried;
            p.kept.extend(added.iter().map(|u| text(u)));
        }
        if matches!(end, Some(End::Budget)) {
            self.job.skip(&format!("the rest of the pair trials ({what})"));
        }
        self.say(format!("# pair trials ({what}): {} move(s) not kept alone, {} pair(s) ({} of them a refused move with its register's holder), {tried} trial compile(s){}; {}", cands.len(), pairs.len(),
            partners.len(), if matches!(end, Some(End::Cap)) { format!(" (the cap, {PAIR_CAP}, reached)") } else { String::new() },
            if added.is_empty() { "none kept".into() } else { format!("kept: {}", added.iter().map(|u| text(u)).collect::<Vec<_>>().join("; ")) }));
        Ok((added, best))
    }
}
