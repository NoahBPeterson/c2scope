//! Register lines from regmap's votes, the pop orders that explain them, and the constants kept in a register.

use super::picks::reg_of;
use super::search::{text, Cand, Rules, Tried, Unit};
use super::{Group, Pass};
use crate::job::{self, Regs, R};
use crate::record::Score;
use crate::run;
use crate::score;
use c2force::directive::{Directive, Reg, RegLine, UnspillLine, Web};
use c2force::log::What;
use c2force::votes;
use indexmap::IndexMap;
use neartriage::listing::Listing;
use std::collections::{BTreeSet, HashMap, HashSet};
use trace::final_il::regs_name;
use trace::regmap::{self, analyse, Asm, Counts, Sides, Source, Votes};
use trace::scratch::{self, Extra, Target};
use trace::x86reg::{Reg as Seen, RegClass};

/// At most: colouring lines of a constant's search, values with mixed votes and the lines of each, inherited webs and theirs.
const KWEB_CAP: usize = 8;
const WEBS: usize = 3;
const WEB_CAP: usize = 6;
const HEIR_CAP: usize = 2;
const PRIO_CAP: usize = 6;
const UNSPILL_CAP: usize = 3;
/// compiles of the re-pins
const CASCADE: usize = 3;
const CALLEE_SAVED: [Reg; 4] = [Reg::EBX, Reg::ESI, Reg::EDI, Reg::EBP];

const FRAME_WHY: &str = "an EBP frame comes from _alloca, a stack aligned beyond 4 (`and esp, -8`: an 8-byte or __declspec(align) local), __try / setjmp, inline asm that names ebp, or \
/Oy-; c2force cannot change the frame kind (docs/c2/frame.md; the source construct is the lever)";

/// `k0`, `k-1`: an integer constant.
fn constant(name: &str) -> bool {
    name.strip_prefix('k').map(|t| t.strip_prefix('-').unwrap_or(t)).is_some_and(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()))
}

/// The original's registers, by how many differing votes.
type Wish = Vec<(Seen, usize)>;

enum Want {
    /// every differing vote moves the value from one register to another, and they are at least as many as the agreeing ones
    Move { from: Seen, to: Seen, note: String },
    /// no one line gives it; the wishes of an integer value
    Mixed { note: String },
}

/// regmap's reading of the original on one compile.
pub(super) struct Regmap {
    pub final_il: Vec<String>,
    sources: IndexMap<String, Source>,
    pub sides: Sides,
}

#[derive(Default)]
struct Wants {
    by: Vec<(String, Want)>,
    wish: HashMap<String, Wish>,
    /// the values whose every vote agrees with our register
    agree: HashMap<String, Seen>,
    voted: HashSet<String>,
}

fn wants(v: &Votes) -> Wants {
    let mut out = Wants::default();
    let mut order: Vec<_> = v.by.iter().filter(|(k, b)| {
        let n = regs_name(&k.0);
        let judged = !b.votes.0.is_empty();
        if judged {
            out.voted.insert(n.clone());
        }
        let ours = matches!(k.1, RegClass::Int | RegClass::Xmm) && judged;
        if ours && b.differs.is_empty() && b.have.0.len() == 1 {
            out.agree.insert(n, b.have.ranked()[0].0);
        }
        ours && !b.differs.is_empty()
    }).collect();
    order.sort_by_key(|x| std::cmp::Reverse(x.1.have.total()));
    for ((var, class), b) in order {
        let n = regs_name(var);
        let moves = b.moves().ranked();
        let want = match moves[..] {
            [((from, to), votes)] if votes >= b.agree => Want::Move { from, to, note: if b.have.0.len() == 1 { String::new() } else { format!("only where it has {from}") } },
            _ => {
                if *class == RegClass::Int {
                    let mut w: Counts<Seen> = Counts(IndexMap::new());
                    b.moves().0.iter().for_each(|((_, to), n)| { w.0.insert(*to, *n); });
                    out.wish.insert(n.clone(), w.ranked());
                }
                Want::Mixed { note: format!("mixed votes ({}): not derived", moves.iter().take(3).map(|((a, b), n)| format!("{a}->{b}:{n}")).collect::<Vec<_>>().join(" ")) }
            }
        };
        out.by.push((n, want));
    }
    out
}

/// What the stretches of the constants with mixed votes want: a stretch goes from one load of the constant to the next.
fn stretches(v: &Votes, mixed: &HashSet<&str>) -> HashMap<String, Wish> {
    let mut out: HashMap<String, Counts<Seen>> = HashMap::new();
    for ((var, class), b) in &v.by {
        let Some((base, _)) = var.split_once('@').filter(|x| *class == RegClass::Int && mixed.contains(x.0)) else { continue };
        if let [((_, to), n)] = b.moves().ranked()[..] {
            if n >= b.agree {
                *out.entry(base.into()).or_insert_with(|| Counts(IndexMap::new())).0.entry(to).or_insert(0) += n;
            }
        }
    }
    out.into_iter().map(|(k, c)| (k, c.ranked())).collect()
}

/// The callee-saved registers a listing restores.
pub(crate) fn saved(l: &Listing) -> BTreeSet<Reg> {
    l.cs_text().iter().filter(|x| x.0 == "pop").filter_map(|x| x.1.trim().parse().ok()).filter(|r| CALLEE_SAVED.contains(r)).collect()
}

fn other_web(a: &Unit, b: &Unit) -> bool {
    job::web(&a[0]) != job::web(&b[0])
}
fn same_web(a: &Unit, b: &Unit) -> bool {
    !other_web(a, b)
}

impl Pass<'_, '_> {
    /// The original's code and ours in this listing.
    pub(super) fn sides(&self, asm: &str) -> R<Sides> {
        let l = job::listing(asm, self.a.asm_func.as_deref().unwrap_or(&self.fname))?;
        let mut listing: Vec<(i64, String)> = l.addrs.iter().flatten().copied().zip(l.cs_text().iter().map(|x| format!("{} {}", x.0, x.1).trim().to_string())).collect();
        listing.sort_by_key(|x| x.0);
        listing.dedup_by_key(|x| x.0);
        Ok(Sides { listing, orig: self.orig.rows.iter().map(|x| Asm(x.0.clone(), x.1.clone())).collect() })
    }
    pub(super) fn regmap(&self) -> R<Regmap> {
        let h = &self.job.hooks;
        let own = h.scratch.clone().ok_or_else(|| format!("c2 {}: no scratch hooks in the build table", self.job.build.id.as_str()))?;
        let hooks: Vec<String> = own.iter().chain(&h.color).chain(h.origin.iter().map(|o| &o.1)).cloned().collect();
        let (log, asm) = self.traced("regmap", &hooks, &[])?;
        let t = scratch::parse(&log, &self.job.func, &Extra::after(own.len(), h), Target::of(&self.job.table)?).map_err(|e| e.to_string())?;
        let (sources, final_il) = regmap::sources(t);
        Ok(Regmap { sources, final_il, sides: self.sides(&asm)? })
    }

    pub(super) fn reg(&mut self) -> R<()> {
        let m = self.regmap()?;
        if m.final_il.is_empty() {
            return job::stop(format!("c2force: regmap found no final IL for {:?}", self.job.func));
        }
        let w = wants(&analyse(&m.final_il, &m.sides, false));
        let mixed: HashSet<&str> = w.by.iter().filter(|x| matches!(x.1, Want::Mixed { .. }) && constant(&x.0)).map(|x| x.0.as_str()).collect();
        let parts = if mixed.is_empty() { HashMap::new() } else { stretches(&analyse(&m.final_il, &m.sides, true), &mixed) };
        let base = self.base.clone();
        let colour: BTreeSet<String> = base.f.rows.iter().flat_map(|r| [Some(r.name.clone()), r.imm.as_ref().and_then(|i| i.kname())]).flatten().collect();
        self.say(format!("# directives derived from {} (regmap: the original's register per value)", self.asm_vs));
        // a second round keeps the given line of a value
        let given: HashSet<String> = self.set.reg.iter().filter_map(job::web).map(|w| w.name.clone()).collect();
        let framed = score::ebp_frame(&self.orig);
        // what the temps that take a web's register want
        let mut heirs: IndexMap<String, Counts<Seen>> = IndexMap::new();
        for (var, want) in &w.by {
            let imm = var.strip_prefix('k').filter(|_| constant(var) && !var.contains('-')).map(|v| format!("imm{v}")).filter(|i| !colour.contains(var) && colour.contains(i));
            let var = imm.as_ref().unwrap_or(var);
            if given.contains(var) {
                continue;
            }
            match want {
                Want::Mixed { note } => {
                    let searched = w.wish.contains_key(var) || parts.contains_key(var);
                    self.say(format!("#   skip {var}: {}", base.mixed_note(var, note, searched)?));
                }
                Want::Move { to, .. } if to.to_string() == "ebp" && framed => {
                    // no value of the original's is in ebp: the votes paired our register with its frame base
                    let ours = if score::ebp_frame(&self.ours()?) { "" } else { " (ours is an ESP frame)" };
                    self.say(format!("#   skip {var} -> ebp: the original uses ebp as its frame pointer (`mov ebp, esp` in its prologue), so none of its values is in ebp: these votes pair \
{var}'s register with its frame base. A frame difference{ours}, not a register choice: {FRAME_WHY}"));
                }
                Want::Move { from, to, note } if colour.contains(var) => {
                    let (webs, why) = base.targets(var, &from.to_string())?;
                    if webs.is_empty() {
                        self.say(format!("#   skip {var} -> {to}: {why}"));
                    }
                    let notes = [note.as_str(), &why].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join("; ");
                    for web in webs {
                        let d: Directive = RegLine { func: self.fname.clone(), var: web, reg: reg_of(*to)? }.into();
                        if !self.avoided(&d) {
                            self.say(format!("#   {d}{}", if notes.is_empty() { String::new() } else { format!("   ({notes})") }));
                            self.add(d);
                        }
                    }
                }
                Want::Move { to, .. } => {
                    let from = m.sources.get(var).or_else(|| m.sources.get(&format!("_{var}")));
                    let mut why = match from {
                        Some(s) => s.text(var),
                        None => base.not_reached(var, &self.job.layout)?.replace("%s", var),
                    };
                    if why.contains("takes its source's register") || why.contains("RewriteAsReal, RegSimpleAssign") {
                        let chain = job::inherits(&m.final_il, var, &colour)?;
                        if let Some(last) = chain.last() {
                            why += &format!("; it takes its register from {}, a Color web: a `reg` line for that one moves it", chain.join(" <- "));
                            let web = regs_name(last);
                            if !w.voted.contains(&web) && !given.contains(&web) {       // it has no votes of its own: a trial
                                heirs.entry(web).or_insert_with(|| Counts(IndexMap::new())).add(*to);
                            }
                        }
                    }
                    self.say(format!("#   skip {var} -> {to}: not a Color web: {why}"));
                }
            }
        }
        // values with mixed votes: each colouring with each register the votes want. Constants by their stretches; then the
        // others, one wanted register before several
        let open = |v: &String| !given.contains(v) && colour.contains(v);
        for (var, _) in w.by.iter().filter(|x| matches!(x.1, Want::Mixed { .. }) && open(&x.0)) {
            if let Some(want) = parts.get(var) {
                self.webs(var, want, KWEB_CAP, "stretches")?;
            }
        }
        let mut rest: Vec<(&String, &Wish)> = vec![];
        for (var, _) in w.by.iter().filter(|x| matches!(x.1, Want::Mixed { .. }) && !given.contains(&x.0) && !parts.contains_key(&x.0)) {
            if let Some(want) = w.wish.get(var) {
                if !base.colourings(var)?.is_empty() {
                    rest.push((var, want));
                }
            }
        }
        rest.sort_by_key(|(v, w)| (w.len() > 1, std::cmp::Reverse(w.iter().map(|x| x.1).sum::<usize>()), v.to_string()));
        for (var, want) in rest.into_iter().take(WEBS) {
            self.webs(var, want, WEB_CAP, "the differing votes")?;
        }
        // a temp that takes its register from a web without votes: a line for the web
        let mut heirs: Vec<(String, Wish)> = heirs.into_iter().map(|(v, c)| (v, c.ranked())).collect();
        heirs.sort_by_key(|(v, w)| (std::cmp::Reverse(w.iter().map(|x| x.1).sum::<usize>()), v.clone()));
        for (var, want) in heirs.into_iter().take(WEBS) {
            if colour.contains(&var) && !self.set.reg.iter().filter_map(job::web).any(|w| w.name == var) {
                self.webs(&var, &want, HEIR_CAP, "the votes of the temps it gives its register")?;
            }
        }
        if self.mine(Group::Reg).is_empty() || self.job.out_of_time() { Ok(()) } else { self.repin(&w.agree) }
    }

    /// The search over a value's webs, each colouring with each wanted register.
    fn webs(&mut self, var: &str, want: &Wish, cap: usize, whose: &str) -> R<()> {
        let base = self.base.clone();
        let cols = base.colourings(var)?;
        if want.is_empty() || cols.is_empty() {
            return Ok(());
        }
        let has = |k: usize| base.f.rows[cols[k]].out.as_ref().map_or("?".into(), ToString::to_string);
        let given = self.lines(&[Group::Reg, Group::Slot, Group::Colour, Group::Value]);
        let what = format!("{var} web search");
        let dir = format!("web_{}", var.replace(|c: char| !c.is_alphanumeric(), "_"));
        let best = self.trial(&dir, &given)?.sc;
        self.say(format!("# {what}: {} colouring(s) ({}), {whose} want {}; with the other lines bdiff {} rdiff {}", cols.len(), (0..cols.len()).map(has).collect::<Vec<_>>().join(" "),
            want.iter().map(|(r, n)| format!("{r}:{n}")).collect::<Vec<_>>().join(" "), best.bdiff, best.rdiff));
        let mut cands = vec![];
        for k in 0..cols.len() {
            for (r, _) in want.iter().filter(|(r, _)| r.to_string() != has(k)) {
                let web = if cols.len() == 1 { Web::all(var) } else { Web::nth(var, k as u32 + 1) };
                let key = Some(k.to_string());
                cands.push(Cand { key: key.clone(), need: key, ..Cand::one(RegLine { func: self.fname.clone(), var: web, reg: reg_of(*r)? }) });
            }
        }
        cands.truncate(cap);
        // two colourings that trade registers only move together
        let kept = self.greedy(&what, &dir, &given, best, &cands, &Rules { held: false, compat: Some(other_web), settles: Some(same_web) })?;
        kept.into_iter().for_each(|d| self.add(d));
        Ok(())
    }

    /// A forced register can move a value that already had the original's: the lines again with each such value put back, and
    /// without the lines that took a callee-saved register both sides save. The closest is kept, on a tie the lines as derived.
    fn repin(&mut self, agree: &HashMap<String, Seen>) -> R<()> {
        let other = self.lines(&[Group::Slot, Group::Colour, Group::Value]);
        let dirs = self.set.reg.clone();
        let mine = self.mine(Group::Reg);
        let base = self.base.clone();
        let run = |ds: &[Directive], what: &str| -> R<(Score, Listing, Option<Regs>)> {
            self.job.progress(&format!("reg cascade: {what}"));
            let t = self.trial("regcascade", &[ds, &other].concat())?;
            Ok((t.sc, job::listing(&t.c.asm, &self.fname)?, run::pick(self.job, &t.c, &self.job.func, None)?))
        };
        // the webs no line names whose register is no longer stock's, the original's
        let moved = |f1: &Regs, ds: &[Directive]| -> R<Vec<(Web, Seen, String)>> {
            let named: HashSet<&str> = ds.iter().filter_map(job::web).map(|w| w.name.as_str()).collect();
            let names: BTreeSet<&String> = base.f.rows.iter().map(|r| &r.name).collect();
            let mut out = vec![];
            for n in names.into_iter().filter(|n| !named.contains(n.as_str()) && !constant(n) && !n.starts_with("imm")) {
                let Some(good) = agree.get(n) else { continue };
                let (c0, c1) = (base.colourings(n)?, f1.colourings(n)?);
                if c0.len() != c1.len() {
                    continue;
                }
                for (k, (a, b)) in c0.iter().zip(&c1).enumerate() {
                    let reg = |f: &Regs, k: usize| f.f.rows[k].out.as_ref().map_or(String::new(), ToString::to_string);
                    let (r0, r1) = (reg(&base, *a), reg(f1, *b));
                    if r0 != r1 && r0 == good.to_string() {
                        out.push((if c0.len() == 1 { Web::all(n) } else { Web::nth(n, k as u32 + 1) }, *good, r1));
                    }
                }
            }
            Ok(out)
        };
        let (sc, l, Some(f1)) = run(&dirs, "the derived reg lines")? else { return Ok(()) };
        let mut gone = moved(&f1, &dirs)?;
        let ours = saved(&self.ours()?);
        let lost: Vec<Reg> = saved(&self.orig).intersection(&ours).copied().filter(|r| !saved(&l).contains(r)).collect();
        if gone.is_empty() && lost.is_empty() {
            return Ok(());
        }
        let lost_names = lost.iter().map(ToString::to_string).collect::<Vec<_>>();
        self.say(format!("# reg cascade: with the derived reg lines bdiff {} rdiff {}; {}{}", sc.bdiff, sc.rdiff,
            if gone.is_empty() { "no value moved".into() } else { format!("moved off the original's register: {}", gone.iter().map(|m| format!("{} {}->{}", m.0, m.1, m.2)).collect::<Vec<_>>().join(" ")) },
            if lost.is_empty() { String::new() } else { format!("; callee-saved register(s) stock and the original save, the forced code not: {}", lost_names.join(" ")) }));
        struct Try {
            sc: Score,
            lines: Vec<Directive>,
            /// derived lines left out
            without: Vec<Directive>,
            what: String,
        }
        let mut tries: Vec<Try> = vec![];
        let mut pins: Vec<Directive> = vec![];
        for _ in 0..CASCADE {
            if gone.is_empty() || self.job.out_of_time() {
                break;
            }
            for (web, good, _) in &gone {
                let p: Directive = RegLine { func: self.fname.clone(), var: web.clone(), reg: reg_of(*good)? }.into();
                if !pins.contains(&p) {
                    pins.push(p);
                }
            }
            let lines = [&dirs[..], &pins].concat();
            let (sc, _, f) = run(&lines, &format!("with {} re-pin(s)", pins.len()))?;
            gone = f.map_or(Ok(vec![]), |f| moved(&f, &lines))?;
            tries.push(Try { sc, lines, without: vec![], what: format!("with the re-pins ({})", text(&pins)) });
        }
        if !lost.is_empty() && !self.job.out_of_time() {
            let mut off = vec![];
            for d in &mine {
                let Some(w) = job::web(d) else { continue };
                if base.colourings(&w.name)?.iter().any(|k| base.f.rows[*k].out.as_ref().is_some_and(|o| lost_names.contains(&o.to_string()))) {
                    off.push(d.clone());
                }
            }
            if !off.is_empty() {
                let named: HashSet<&str> = off.iter().filter_map(job::web).map(|w| w.name.as_str()).collect();
                let pinned = pins.iter().filter(|p| !job::web(p).is_some_and(|w| named.contains(w.name.as_str())));
                let lines: Vec<Directive> = dirs.iter().filter(|d| !off.contains(d)).chain(pinned).cloned().collect();
                let (sc, _, _) = run(&lines, &format!("without the line(s) that take {}", lost_names.join("/")))?;
                tries.push(Try { sc, lines, what: format!("without {} (they take {} off stock's value; re-pins kept)", text(&off), lost_names.join("/")), without: off });
            }
        }
        let best = tries.iter().enumerate().filter(|t| t.1.sc < sc).min_by_key(|t| t.1.sc).map(|t| t.0);
        for (k, t) in tries.iter().enumerate() {
            self.say(format!("#   {}: bdiff {} rdiff {}{}", t.what, t.sc.bdiff, t.sc.rdiff, if Some(k) == best { "  <- kept" } else { "" }));
        }
        let Some(b) = best.map(|k| tries.swap_remove(k)) else {
            self.say("#   kept the reg lines as derived (no trial is closer)");
            return Ok(());
        };
        for d in b.lines.iter().filter(|d| !dirs.contains(d)) {
            self.say(format!("#   {d}   (re-pinned: stock had the original's register; a forced line moved it)"));
            self.der.push(d.clone());
        }
        for d in &b.without {
            self.say(format!("#   dropped  {d}"));
            self.notes.push((d.to_string(), vec![format!("displaced a callee-saved register stock and the original save ({}); closer without it (bdiff {} rdiff {} with, {} {} without)",
                lost_names.join("/"), sc.bdiff, sc.rdiff, b.sc.bdiff, b.sc.rdiff)]));
        }
        self.der.retain(|d| !b.without.contains(d));
        self.set.reg = b.lines;
        Ok(())
    }

    /// Pop orders that explain derived register lines: `prio V before:C` in place of `reg V R`, C the value that took R. Kept
    /// when the code is no further from the original: one choice upstream replaces the forced register.
    pub(super) fn prio(&mut self) -> R<()> {
        let mine = self.mine(Group::Reg);
        if mine.is_empty() {
            self.say("# prio search: no derived register line to explain");
            return Ok(());
        }
        let regs: Vec<Directive> = self.set.reg.iter().filter(|d| mine.contains(d)).cloned().collect();
        let mut cands: Vec<(Directive, Directive)> = self.base.prio_candidates(&regs)?.into_iter().map(|(k, p)| (regs[k].clone(), p)).collect();
        cands.truncate(PRIO_CAP);
        if cands.is_empty() {
            self.say("# prio search: no derived register a pop order explains (no reg line whose register an earlier colouring took)");
            return Ok(());
        }
        struct State {
            reg: Vec<Directive>,
            kept: Vec<Directive>,
            best: Score,
            alone: Vec<(Score, Unit)>,
        }
        let other = self.lines(&[Group::Slot, Group::Colour, Group::Value]);
        let mut st = State { best: self.trial("prio", &[&self.set.reg[..], &other].concat())?.sc, reg: self.set.reg.clone(), kept: vec![], alone: vec![] };
        self.say(format!("# prio search: {} register line(s) a pop order may explain ({}); with the other lines bdiff {} rdiff {}", cands.len(),
            cands.iter().map(|c| c.1.to_string()).collect::<Vec<_>>().join("; "), st.best.bdiff, st.best.rdiff));
        let late = super::search::scan(self.job, &cands, &mut st, |st, (d, p)| {
            let ls: Vec<Directive> = st.reg.iter().filter(|x| *x != d).chain(&other).chain(&st.kept).chain([p]).cloned().collect();
            self.trial("prio", &ls)
        }, |st, (d, p), t| {
            if !t.held(p) || t.sc > st.best {
                st.alone.push((t.sc, vec![p.clone()]));
                return Ok(false);
            }
            self.say(format!("#   {p}   (in place of `{d}`: bdiff {} rdiff {})", t.sc.bdiff, t.sc.rdiff));
            st.best = t.sc;
            st.kept.push(p.clone());
            // derived lines the new order made c2's own choice
            let same = |x: &Directive| mine.contains(x) && t.number(x).is_some_and(|n| {
                let e = t.c.answers.force.of(n);
                !e.is_empty() && e.iter().all(|e| e.what == What::Same)
            });
            st.reg.retain(|x| x != d);
            let (own, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut st.reg).into_iter().partition(|x| same(x));
            st.reg = rest;
            if !own.is_empty() {
                self.say(format!("#     (now c2's own choice, left out: {})", own.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("; ")));
            }
            Ok(true)
        })?;
        if late {
            self.job.skip("the rest of the prio search");
        }
        let State { reg, mut kept, best, mut alone } = st;
        alone.sort_by_key(|x| x.0);
        let left: Vec<Unit> = alone.into_iter().map(|x| x.1).collect();
        let pair = |units: &[&Unit]| -> R<Tried> {
            let ls: Vec<Directive> = reg.iter().chain(&other).chain(&kept).chain(units.iter().copied().flatten()).cloned().collect();
            let t = self.trial("prio", &ls)?;
            Ok(Tried { sc: t.sc, held: units.iter().map(|u| u.iter().all(|d| t.held(d))).collect() })
        };
        let more = self.pairs("prio search", &left, &[], best, &pair, Some(other_web))?.0;
        kept.extend(more.concat());
        self.set.reg = reg;                     // (the replaced lines stay derived: the pair stage may bring one back)
        for d in kept {
            if !self.avoided(&d) {
                self.add(d);
            }
        }
        Ok(())
    }

    /// The constants the original keeps in a register where ours has an immediate and a web without a register: `unspill`, then
    /// with the register the votes want.
    pub(super) fn unspill(&mut self) -> R<()> {
        let ours = self.sides(&self.asm0)?;
        let pairs = |v: &[Asm]| v.iter().map(|x| (x.0.clone(), x.1.clone())).collect::<Vec<_>>();
        let mine: Vec<Asm> = ours.listing.iter().map(|x| Asm::of(&x.1)).collect();
        let mut by: IndexMap<String, Vec<(String, u64)>> = IndexMap::new();
        for (k, r, n) in votes::unspill(&pairs(&mine), &pairs(&ours.orig)) {
            by.entry(k).or_default().push((r, n));
        }
        let spilled: HashSet<String> = self.base.f.rows.iter().filter(|r| matches!(r.out, Some(trace::regs::Outcome::SpillOrDefer))).filter_map(|r| r.imm.as_ref()?.kname()).collect();
        let mut cands: Vec<(String, Vec<(String, u64)>)> = by.into_iter().filter(|c| spilled.contains(&c.0)).collect();
        if cands.is_empty() {
            return Ok(());
        }
        cands.iter_mut().for_each(|c| c.1.sort_by_key(|x| std::cmp::Reverse(x.1)));
        cands.sort_by_key(|c| (std::cmp::Reverse(c.1.iter().map(|x| x.1).sum::<u64>()), c.0.clone()));
        let given = self.lines(&[Group::Reg, Group::Slot, Group::Colour, Group::Value]);
        let mut best = self.trial("unspill", &given)?.sc;
        self.say(format!("# unspill search: {} constant(s) the original keeps in a register where we have an immediate, with a web spilled or deferred in ours ({}); with the other kinds bdiff {} \
rdiff {}", cands.len(), cands.iter().take(UNSPILL_CAP).map(|(k, r)| format!("{k}:{}", r.iter().map(|x| format!("{}:{}", x.0, x.1)).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(" "),
            best.bdiff, best.rdiff));
        let (mut kept, mut alone): (Vec<Directive>, Vec<(Score, Unit)>) = (vec![], vec![]);
        for (k, regs) in cands.iter().take(UNSPILL_CAP) {
            if self.job.out_of_time() {
                self.job.skip("the rest of the unspill search");
                break;
            }
            let un: Directive = UnspillLine { func: self.fname.clone(), var: Web::all(k) }.into();
            let reg: Directive = RegLine { func: self.fname.clone(), var: Web::all(k), reg: regs[0].0.parse()? }.into();
            for unit in [vec![un.clone()], vec![un, reg]] {
                let sc = self.trial("unspill", &[&given[..], &kept, &unit].concat())?.sc;
                if sc < best {
                    self.say(format!("#   {}   (bdiff {} rdiff {})", text(&unit), sc.bdiff, sc.rdiff));
                    best = sc;
                    kept.extend(unit);
                    break;
                }
                alone.push((sc, unit));
            }
        }
        alone.sort_by_key(|x| x.0);
        let left: Vec<Unit> = alone.into_iter().map(|x| x.1).collect();
        let pair = |units: &[&Unit]| -> R<Tried> {
            let ls: Vec<Directive> = given.iter().chain(&kept).chain(units.iter().copied().flatten()).cloned().collect();
            let t = self.trial("unspill", &ls)?;
            Ok(Tried { sc: t.sc, held: units.iter().map(|u| u.iter().all(|d| t.held(d))).collect() })
        };
        let more = self.pairs("unspill search", &left, &[], best, &pair, Some(other_web))?.0;
        kept.extend(more.concat());
        for d in kept {
            let had = matches!(d, Directive::Unspill(_)) && given.iter().any(|x| matches!(x, Directive::Spill(_) | Directive::Unspill(_)) && job::web(x) == job::web(&d));
            if !had {
                self.add(d);
            }
        }
        Ok(())
    }
}
