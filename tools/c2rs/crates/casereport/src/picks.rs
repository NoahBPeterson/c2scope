//! RegAssign's picks against the original's, through the whole function: where the rotation cursor of the original is
//! another one than ours, from which case on, and which register each pick has with that shift.
//!
//! The original's picks are not traced, only read off its code. So every assumption about its cursor is a replay of
//! c2's pick rule (rasim scratch.rs) on our picks: "the cursor goes on as in ours", and, behind a case whose own code
//! differs (its number of picks may too), each of the three registers it can stand at. The registers read off the
//! original rule the wrong ones out.

use crate::rows::Cases;
use rasim::scratch::{Position, Replayer};
use rayon::prelude::*;
use std::collections::{BTreeSet, HashMap};
use trace::final_il::Places;
use trace::regmap::{addr_order, Asm, FinalOps, Source};
use trace::scratch::{Run, TempClass};
use trace::scratch_origin::RiscifyCall;
use trace::x86reg::{Reg, RegClass, SCRATCH};

/// Why the cursor may stand elsewhere in the original.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// the case's own instructions differ
    Code,
    /// the case follows another one in the original
    Order,
    /// nothing that shows in the instructions: between the last right pick and the first wrong one
    Unseen,
}

/// The original's cursor leaves ours, or comes back to it.
#[derive(Clone, Debug)]
pub struct Shift {
    /// index of the first pick behind it
    pub at: usize,
    /// the cursor there, as an index into eax, ecx, edx
    pub cursor: usize,
    /// the rows it can come from (one, unless no pick between them can be read)
    pub rows: Vec<usize>,
    pub cause: Cause,
    /// picks read off the original that are right with it and wrong without it
    pub shown: usize,
    /// the loads into eax, ecx and edx that only one side of its case has make up the same number of steps
    pub counted: bool,
    /// an edit to our picks that gives the same registers up to the next shift
    pub edit: Option<String>,
}

impl Shift {
    /// More than one pick says so, or one and the instructions of the case it comes from.
    pub fn sure(&self) -> bool {
        self.shown >= 2 || self.shown == 1 && self.counted
    }
}

pub struct Pick {
    pub n: usize,
    /// listing offset of its instruction, or of the last pick's before it that has one
    pub at: i64,
    pub row: Option<usize>,
    pub ours: Option<Reg>,
    /// the original's register
    pub read: Option<Reg>,
    /// an integer pick the rule reproduces
    pub modelled: bool,
    names: Vec<String>,
}

#[derive(Clone, Default)]
struct Path {
    shifts: Vec<Shift>,
    /// picks with another register than the rule gives, for no reason we see
    local: Vec<(usize, Reg)>,
}

#[derive(Clone)]
struct Guess {
    at: Position,
    path: Path,
    /// its last shift is one of several that fit so far
    open: bool,
}

pub struct Walk {
    pub picks: Vec<Pick>,
    pub shifts: Vec<Shift>,
    /// per pick: the original's register as the replay gives it
    pub expected: Vec<Option<Reg>>,
    /// per pick: the shifts in force (none: the cursor is ours)
    pub active: Vec<Vec<usize>>,
    pub local: HashMap<usize, Reg>,
    /// picks the rule does not reproduce in our own compile
    pub missed: usize,
    by_name: HashMap<String, Vec<usize>>,
    /// register of each Riscify call with the shifted picks live
    riscify: HashMap<usize, Option<Reg>>,
}

/// What the walk reads.
pub struct Inputs<'a> {
    pub cases: &'a Cases,
    pub run: &'a Run,
    pub pos: &'a Places,
    pub calls: &'a [RiscifyCall],
    pub replayer: &'a Replayer,
    pub ops: &'a FinalOps,
    pub ours: &'a [Asm],
    pub orig: &'a [Asm],
    /// listing offset of each of our rows
    pub addrs: &'a [i64],
}

/// The original's register at each operand position of an aligned pair: (ours, the original's). None: not the same operands.
fn operands(ours: &Asm, orig: &Asm) -> Option<Vec<(Reg, Reg)>> {
    let (ra, rb) = (ours.regs(), orig.regs());
    if ra.len() != rb.len() {
        return None;
    }
    let sorted = |v: &[Reg]| {
        let mut v = v.to_vec();
        v.sort();
        v
    };
    // the same two operands the other way round: no register choice
    if ours.shape().commutes() && orig.shape().commutes() && sorted(&ra) == sorted(&rb) {
        return Some(ra.iter().map(|r| (*r, *r)).collect());
    }
    let rb = addr_order(&ours.1, &orig.1, &rb).0;
    Some(ra.into_iter().zip(rb).collect())
}

fn picks(i: &Inputs) -> (Vec<Pick>, HashMap<String, Vec<usize>>) {
    let index: HashMap<i64, usize> = i.addrs.iter().enumerate().map(|(k, a)| (*a, k)).collect();
    let mut at = 0;
    let mut out: Vec<Pick> = i.run.picks.iter().map(|p| {
        let off = p.instr.and_then(|t| i.pos.get(&t)).map(|x| x.off);
        at = off.unwrap_or(at);
        let mut names: Vec<String> = [p.il_temp().map(str::to_string), p.temp_name()].into_iter().flatten().collect();
        names.dedup();
        let int = p.detail.as_ref().is_some_and(|d| d.cls == TempClass::Int);
        Pick { n: p.n, at, row: off.and_then(|o| i.cases.row_of.get(index.get(&o)?).copied()), ours: p.reg, read: None, modelled: int, names }
    }).collect();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for (k, p) in out.iter().enumerate() {
        for n in &p.names {
            by_name.entry(n.clone()).or_default().push(k);
        }
    }
    let mut votes: HashMap<usize, BTreeSet<Reg>> = HashMap::new();
    for (r, row) in i.cases.rows.iter().enumerate().filter(|x| x.1.same_code()) {
        for &(o, d) in &row.pairs {
            let (Some(named), Some(regs)) = (i.ops.get(&i.addrs[d]), operands(&i.ours[d], &i.orig[o])) else { continue };
            for (reg, var) in named {
                let of: Vec<usize> = by_name.get(var).into_iter().flatten().copied().filter(|k| out[*k].row == Some(r) && out[*k].ours == Some(*reg)).collect();
                if let [k] = of[..] {
                    votes.entry(k).or_default().extend(regs.iter().filter(|x| x.0 == *reg).map(|x| x.1));
                }
            }
        }
    }
    for (k, v) in votes {
        if let (1, Some(r)) = (v.len(), v.first()) {
            out[k].read = Some(*r);
        }
    }
    (out, by_name)
}

fn reg(r: &str) -> Option<Reg> {
    Reg::named(r)
}

struct Walker<'a> {
    rep: &'a Replayer,
    picks: &'a [Pick],
    /// before pick k: the rows behind which the cursor can be any, and why
    open: Vec<Option<(Vec<usize>, Cause)>>,
    /// our own replay's cursor before and after each pick, and the traced cursor after it where the rule misses it
    base: Vec<(usize, usize)>,
}

impl Walker<'_> {
    /// Pick k from `at` on: its register. A pick the rule misses in our own compile keeps the traced register.
    fn step(&self, k: usize, at: &mut Position) -> Option<Reg> {
        let before = at.cursor();
        let g = self.rep.step(k, at);
        if self.picks[k].modelled {
            return reg(&g.reg);
        }
        if before == self.base[k].0 {
            *at = at.with_cursor(self.base[k].1);
        }
        let ours = self.picks[k].ours;
        if let Some(r) = ours {
            self.rep.place(k, at, &r.to_string());
        }
        ours
    }

    fn read(&self, k: usize) -> Option<Reg> {
        self.picks[k].read.filter(|_| self.picks[k].modelled)
    }

    /// Right picks from k on, up to the first wrong one, the next place where the cursor can be any, or five.
    fn ahead(&self, from: usize, at: &Position) -> usize {
        let (mut at, mut right) = (at.clone(), 0);
        for k in from..self.picks.len().min(from + 80) {
            if right == 5 || self.open[k].is_some() {
                break;
            }
            let got = self.step(k, &mut at);
            match self.read(k) {
                Some(r) if got == Some(r) => right += 1,
                Some(_) => break,
                None => {}
            }
        }
        right
    }

    fn walk(&self, unseen: impl Fn(usize, usize) -> Vec<usize>) -> Path {
        let mut all = vec![Guess { at: self.rep.start(), path: Path::default(), open: false }];
        let mut last_right = 0;
        for k in 0..self.picks.len() {
            if let Some((rows, cause)) = &self.open[k] {
                self.reopen(&mut all, k, rows, *cause);
            }
            let before = all[0].clone();
            let got: Vec<Option<Reg>> = all.iter_mut().map(|g| self.step(k, &mut g.at)).collect();
            if let Some(r) = self.read(k) {
                if got.iter().any(|g| *g == Some(r)) {
                    let mut it = got.iter();
                    all.retain(|_| it.next().is_some_and(|g| *g == Some(r)));
                } else {
                    all = vec![self.wrong(k, r, before, &all[0], || unseen(last_right, k))];
                }
                last_right = k;
            }
            // two guesses that have come to the same cursor are one: the earlier one, which has the fewer shifts
            let mut seen = BTreeSet::new();
            all.retain(|g| seen.insert(g.at.cursor()));
            if let [one] = &mut all[..] {
                one.open = false;
            }
        }
        all.swap_remove(0).path
    }

    /// The cursor can be any here.
    fn reopen(&self, all: &mut Vec<Guess>, k: usize, rows: &[usize], cause: Cause) {
        for g in all.iter_mut().filter(|g| g.open) {
            if let Some(s) = g.path.shifts.last_mut() {
                s.rows.extend(rows.iter().filter(|r| !s.rows.contains(r)).collect::<Vec<_>>());
            }
        }
        for c in 0..SCRATCH.len() {
            if all.iter().any(|g| g.at.cursor() == c) {
                continue;
            }
            let from = &all[0];
            let mut path = from.path.clone();
            let mut of = rows.to_vec();
            if let Some(s) = path.shifts.last().filter(|_| from.open).cloned() {
                of = s.rows;
                path.shifts.pop();
            }
            path.shifts.push(Shift { at: k, cursor: c, rows: of, cause, shown: 0, counted: false, edit: None });
            all.push(Guess { at: from.at.with_cursor(c), path, open: true });
        }
    }

    /// No guess gives pick k the original's register `r`: a shift that starts here, or this pick alone.
    fn wrong(&self, k: usize, r: Reg, before: Guess, after: &Guess, rows: impl Fn() -> Vec<usize>) -> Guess {
        let mut local = after.clone();
        self.rep.place(k, &mut local.at, &r.to_string());
        local.path.local.push((k, r));
        local.open = false;
        let mut best = (self.ahead(k + 1, &local.at), local);
        for c in (0..SCRATCH.len()).filter(|c| *c != before.at.cursor()) {
            let mut at = before.at.with_cursor(c);
            if self.step(k, &mut at) != Some(r) {
                continue;
            }
            let right = self.ahead(k + 1, &at);
            if right > best.0 {
                let mut path = before.path.clone();
                path.shifts.push(Shift { at: k, cursor: c, rows: rows(), cause: Cause::Unseen, shown: 0, counted: false, edit: None });
                best = (right, Guess { at, path, open: false });
            }
        }
        best.1
    }
}

/// Before which picks the original's cursor is not known from the one before: behind a row with other code, and at a
/// row that follows another one in the original.
fn openings(i: &Inputs, picks: &[Pick]) -> Vec<Option<(Vec<usize>, Cause)>> {
    let rows = &i.cases.rows;
    let mut laid: Vec<usize> = (0..rows.len()).collect();
    laid.sort_by_key(|r| (rows[*r].name != "outside", rows[*r].draft_at));
    let moved: BTreeSet<usize> = (1..laid.len()).filter(|k| laid[*k] != laid[k - 1] + 1).map(|k| laid[k]).collect();
    (0..picks.len()).map(|k| {
        let p = &picks[k];
        let (from, row) = match k {
            0 => (0, None),
            _ => (picks[k - 1].at, picks[..k].iter().rev().find_map(|q| q.row)),
        };
        if p.row.is_none() || p.row == row {
            return None;
        }
        let mut of: Vec<usize> = row.into_iter().chain(laid.iter().copied().filter(|r| (from + 1..=p.at).contains(&rows[*r].draft_at) && Some(*r) != p.row))
            .filter(|r| rows[*r].other_code()).collect();
        of.dedup();
        if !of.is_empty() {
            return Some((of, Cause::Code));
        }
        p.row.filter(|r| moved.contains(r)).map(|r| (vec![r], Cause::Order))
    }).collect()
}

pub fn walk(i: &Inputs) -> Walk {
    let (mut picks, by_name) = picks(i);
    // our own picks first: what the rule gives without any shift
    let mut at = i.replayer.start();
    let (mut base, mut missed) = (vec![], 0);
    for (k, p) in picks.iter_mut().enumerate() {
        let before = at.cursor();
        let g = i.replayer.step(k, &mut at);
        if p.modelled && (!g.modelled || reg(&g.reg) != p.ours) {
            p.modelled = false;
            missed += 1;
        }
        if !p.modelled {
            let traced = i.run.picks[k].detail.as_ref().and_then(|d| d.cur_after).and_then(|r| SCRATCH.iter().position(|s| *s == r));
            at = at.with_cursor(traced.unwrap_or(at.cursor()));
            if let Some(r) = p.ours {
                i.replayer.place(k, &mut at, &r.to_string());
            }
        }
        base.push((before, at.cursor()));
    }
    let w = Walker { rep: i.replayer, picks: &picks, open: openings(i, &picks), base };
    // rows between two picks whose instructions are the same in another order: nothing of their picks was read
    let unseen = |from: usize, to: usize| {
        let mut v: Vec<usize> = picks[from..=to].iter().filter_map(|p| p.row).filter(|r| !i.cases.rows[*r].same_code()).collect();
        v.extend(picks[to].row);
        v.dedup();
        v
    };
    let Path { mut shifts, local } = w.walk(unseen);
    let local: HashMap<usize, Reg> = local.into_iter().collect();
    // once more with what was found: the registers, and what each shift explains
    let (mut at, mut without) = (i.replayer.start(), i.replayer.start());
    let (mut expected, mut active, mut force, mut now) = (vec![], vec![], Vec::<usize>::new(), 0);
    for k in 0..picks.len() {
        while shifts.get(now).is_some_and(|s| s.at == k) {
            without = at.clone();
            at = at.with_cursor(shifts[now].cursor);
            force.push(now);
            now += 1;
        }
        if at.cursor() == w.base[k].0 {
            force.clear();
        }
        let mut got = w.step(k, &mut at);
        let other = if now > 0 { w.step(k, &mut without) } else { got };
        if let Some(r) = local.get(&k) {
            i.replayer.place(k, &mut at, &r.to_string());
            i.replayer.place(k, &mut without, &r.to_string());
            got = Some(*r);
        } else if now > 0 && w.read(k).is_some_and(|r| Some(r) == got && Some(r) != other) {
            shifts[now - 1].shown += 1;
        }
        expected.push(got);
        active.push(force.clone());
    }
    for s in &mut shifts {
        let steps = s.rows.iter().map(|r| loads(i, &i.cases.rows[*r])).sum::<i64>().rem_euclid(3);
        s.counted = steps != 0 && s.rows.len() == 1 && s.cursor as i64 == (w.base[s.at].0 as i64 + steps) % 3;
    }
    let edits: Vec<Option<String>> = (0..shifts.len()).into_par_iter().map(|s| edit(i, &w, &shifts, s, &expected, &local)).collect();
    shifts.iter_mut().zip(edits).for_each(|(s, e)| s.edit = e);
    let riscify = riscify(i, &picks, &expected);
    Walk { picks, shifts, expected, active, local, missed, by_name, riscify }
}

/// How many more loads into eax, ecx or edx the original has in a case: about as many more rotation picks.
fn loads(i: &Inputs, row: &crate::rows::Row) -> i64 {
    let load = |a: &Asm| matches!(a.0.as_str(), "mov" | "movsx" | "movzx" | "lea") && Reg::of_part(a.1.split(',').next().unwrap_or("").trim()).is_some_and(|r| r.scratch_index().is_some());
    row.missing.iter().filter(|k| load(&i.orig[**k])).count() as i64 - row.extra.iter().filter(|k| load(&i.ours[**k])).count() as i64
}

/// One or two temporaries more, or one fewer, in the case the shift comes from, when that gives every register read off
/// the original up to the next shift.
fn edit(i: &Inputs, w: &Walker, shifts: &[Shift], s: usize, expected: &[Option<Reg>], local: &HashMap<usize, Reg>) -> Option<String> {
    let (at, n) = (shifts[s].at, w.picks[shifts[s].at].n);
    let end = shifts.get(s + 1).map_or(w.picks.len(), |x| x.at);
    let before: Vec<String> = shifts[..s].iter().map(|x| format!("cur:{}:{}", w.picks[x.at].n, SCRATCH[x.cursor])).collect();
    let mut tries = vec![format!("ins:{n}"), format!("ins:{n} ins:{n}")];
    tries.extend((0..at).rev().take_while(|k| w.picks[*k].row.is_none_or(|r| shifts[s].rows.contains(&r))).filter(|k| w.picks[*k].modelled).take(12)
        .map(|k| format!("drop:{}", w.picks[k].n)));
    tries.into_iter().find(|t| {
        let all: Vec<String> = before.iter().cloned().chain(t.split(' ').map(str::to_string)).collect();
        let got = i.replayer.replay(&all);
        (at..end).filter(|k| !local.contains_key(k)).all(|k| {
            w.read(k).filter(|r| Some(*r) == expected[k]).is_none_or(|r| got[k].as_ref().and_then(|g| reg(&g.reg)) == Some(r))
        })
    })
}

/// cl 13.10: Riscify's registers when the scratch registers live at each call are the shifted ones. Which pick holds a
/// register there is the last one before the call, in the same case, that took it.
fn riscify(i: &Inputs, picks: &[Pick], expected: &[Option<Reg>]) -> HashMap<usize, Option<Reg>> {
    if i.calls.is_empty() {
        return HashMap::new();
    }
    let off: HashMap<usize, i64> = i.calls.iter().filter_map(|c| Some((c.n, c.off?))).collect();
    let row = |at: i64| i.addrs.binary_search(&at).ok().and_then(|k| i.cases.row_of.get(&k).copied());
    let holder = |n: usize, r: &str| -> String {
        let held = off.get(&n).and_then(|at| {
            let here = row(*at)?;
            let end = picks.partition_point(|p| p.at <= *at);
            (0..end).rev().take_while(|k| picks[*k].row.is_none_or(|x| x == here)).find(|k| picks[*k].ours == reg(r)).and_then(|k| expected[k])
        });
        held.map_or_else(|| r.to_string(), |h| h.to_string())
    };
    let plain = i.replayer.riscify(|_, r| r.to_string());
    let shifted = i.replayer.riscify(holder);
    // a call the rule misses in our own compile says nothing
    i.calls.iter().filter(|c| plain.get(&c.n).is_some_and(|r| r.as_deref().and_then(reg) == c.reg))
        .filter_map(|c| Some((c.n, shifted.get(&c.n)?.as_deref().and_then(reg)))).collect()
}

/// What the register differences of one row come from.
#[derive(Clone, Debug, PartialEq)]
pub enum Registers {
    Same,
    /// each follows from the shifts
    Follows(Vec<usize>),
    /// a pick of the row itself has another register than the rule gives with every shift before it
    Own(String),
    Unclear(String),
}

pub fn registers(i: &Inputs, w: &Walk, r: usize, sources: &indexmap::IndexMap<String, Source>) -> Registers {
    let row = &i.cases.rows[r];
    let mine: Vec<usize> = (0..w.picks.len()).filter(|k| w.picks[*k].row == Some(r)).collect();
    let (mut differs, mut from, mut own, mut unclear) = (false, BTreeSet::new(), None, None);
    for &(o, d) in &row.pairs {
        let (ours, orig) = (&i.ours[d], &i.orig[o]);
        let Some(regs) = operands(ours, orig) else {
            if ours.regs() != orig.regs() {
                differs = true;
                unclear.get_or_insert_with(|| format!("`{ours}` against `{orig}`: not the same operands"));
            }
            continue;
        };
        let none = vec![];
        let named = i.ops.get(&i.addrs[d]).unwrap_or(&none);
        for (a, b) in regs.into_iter().filter(|x| x.0 != x.1) {
            differs = true;
            if a.class() != RegClass::Int {
                unclear.get_or_insert_with(|| format!("`{ours}` against `{orig}`: {} registers are not compared with a model here", a.class()));
                continue;
            }
            let vars: Vec<&String> = named.iter().filter(|x| x.0 == a).map(|x| &x.1).collect();
            let of = |v: &String| w.by_name.get(v).into_iter().flatten().copied().find(|k| w.picks[*k].row == Some(r) && w.picks[*k].ours == Some(a));
            if let Some(k) = vars.iter().find_map(|v| of(v)) {
                if w.local.contains_key(&k) || w.expected[k] != Some(b) {
                    own.get_or_insert_with(|| format!("pick {} (`{ours}` against `{orig}`) is not what the rule gives with the shifts before it", w.picks[k].n));
                } else {
                    from.extend(shifts_at(w, &mine, k));
                }
                continue;
            }
            let source = vars.iter().find_map(|v| sources.get(*v));
            let var = vars.first().map_or("a value without a name".to_string(), |v| v.to_string());
            match source {
                Some(Source::Color) => {
                    unclear.get_or_insert_with(|| format!("{var} is {b} in the original, {a} in ours: a variable's register (Color), not the rotation"));
                }
                Some(Source::Riscify(n)) => match w.riscify.get(n) {
                    Some(Some(got)) if *got == b => from.extend(mine.iter().flat_map(|k| &w.active[*k])),
                    _ => {
                        unclear.get_or_insert_with(|| format!("{var} is {b} in the original, {a} in ours: Riscify's call R{n}, which the shift alone does not turn"));
                    }
                },
                // a value that takes its source's register: another pick of the row moved the same way
                _ => match mine.iter().find(|k| w.picks[**k].ours == Some(a) && w.expected[**k] == Some(b) && !w.local.contains_key(k)) {
                    Some(k) => from.extend(shifts_at(w, &mine, *k)),
                    None => {
                        unclear.get_or_insert_with(|| format!("{var} is {b} in the original, {a} in ours (`{ours}`): no pick gives it"));
                    }
                },
            }
        }
    }
    let weak = from.iter().find(|s| !w.shifts[**s].sure());
    match (own, unclear) {
        _ if !differs => Registers::Same,
        (Some(o), _) => Registers::Own(o),
        (_, Some(u)) => Registers::Unclear(u),
        _ if from.is_empty() => Registers::Unclear("its picks have other registers with the cursor where ours is".into()),
        _ => match weak {
            Some(s) => Registers::Unclear(format!("a shift fits, but {} pick read off the original shows it: one shift always fits one pick", w.shifts[*s].shown)),
            None => Registers::Follows(from.into_iter().collect()),
        },
    }
}

/// The shifts in force at pick k, or at the last pick of its row before it that had one (its register came from there).
fn shifts_at(w: &Walk, mine: &[usize], k: usize) -> Vec<usize> {
    mine.iter().rev().filter(|q| **q <= k).map(|q| &w.active[*q]).find(|a| !a.is_empty()).cloned().unwrap_or_default()
}
