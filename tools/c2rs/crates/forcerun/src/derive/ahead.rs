//! What decides the IL: the inline sites, the two-address destinations; and the operand sorts.

use super::search::scan;
use super::{Group, Pass};
use crate::job::{self, Compiled, R};
use crate::run;
use crate::score;
use crate::set::is_log;
use c2force::directive::{DestLine, Directive, InlineLine, InlinePath, List, ListLine, PrioLine, PrioMode, SwapLine, Web, DEST_LIST};
use c2force::kinds::Kind;
use c2force::log::{InlineSite, What};
use c2force::text::calls;
use c2force::votes::{self, Gaps, Weighed};
use neartriage::listing::Listing;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use toolchain::paths::basename;

/// The most trial compiles of the inline derive, in one round, and of the dest derive.
const INLINE_CAP: usize = 16;
const INLINE_ROUND: usize = 8;
const DEST_CAP: usize = 12;

/// The two-address instructions of `dest` (13.10's opcodes).
fn dest_op(op: Option<u64>) -> Option<&'static str> {
    Some(match op? { 0x2d => "add", 0x2e => "and", 0x30 => "or", 0x34 => "xor", 0xc1 => "imul", _ => return None })
}

/// Per instruction of a listing the source line of the `; N :` comment above it; and the function's base line, what a site's
/// L<n> counts from: the line before a `{` that stands alone on the first commented line, else that line.
pub fn source_lines(asm: &str, func: &str) -> R<(Vec<Option<i64>>, i64)> {
    let text = run::read(asm)?;
    let text = &text[toolchain::names::listing_proc(&text, func)?];
    static RE: std::sync::OnceLock<(regex::Regex, regex::Regex)> = std::sync::OnceLock::new();
    let (src, code) = RE.get_or_init(|| (regex::Regex::new(r"^; (\d+)\s+:(.*)$").unwrap(),
        regex::Regex::new(r"^(?:\s+[0-9a-f]{5})?\t[0-9a-f]{2}(?: [0-9a-f]{2})* *\t+ \w+").unwrap()));
    let (mut out, mut cur, mut base) = (vec![], None, None);
    for ln in text.lines() {
        if let Some(m) = src.captures(ln) {
            let n: i64 = m[1].parse().unwrap_or(0);
            cur = Some(n);
            base.get_or_insert(if m[2].trim() == "{" { n - 1 } else { n });
        } else if code.is_match(ln) {
            out.push(cur);
        }
    }
    Ok((out, base.unwrap_or(0)))
}

/// How a trial compares for the inline derive: how far the call counts are apart, then (rdiff, bdiff).
type Closeness = (usize, (i64, i64));

struct State {
    c: Compiled,
    l: Listing,
    best: Closeness,
}

impl Pass<'_, '_> {
    fn blind(&self, l: &Listing) -> (i64, i64) {
        let s = score::score(l, &self.orig);
        (s.rdiff, s.bdiff)
    }
    fn closeness(&self, l: &Listing) -> Closeness {
        (score::shape(l)[1].abs_diff(score::shape(&self.orig)[1]), self.blind(l))
    }

    /// Rounds of trial compiles on the stock compile. A call only the original makes asks for `no` on a site ours inlined, one
    /// only ours makes for `yes` on a site the cost model kept a call; the length difference asks for the callees' plain lines.
    /// The best trial of a round is kept when the code is closer with the call counts no further apart. -> lines were added
    pub(super) fn inline(&mut self, stock: Compiled) -> R<bool> {
        let log: Directive = ListLine { func: self.fname.clone(), what: List::Inline }.into();
        let given: Vec<Directive> = self.set.inline.iter().filter(|d| !is_log(d)).cloned().collect();
        let c = if given.is_empty() { stock } else { self.job.compile("inline-given", Some(&[given.clone(), vec![log.clone()]].concat()))? };
        let l = job::listing(&c.asm, &self.fname)?;
        let mut st = State { best: self.closeness(&l), c, l };
        self.say(format!("# inline derive against {}: calls the original {}, ours {} ({} apart); rdiff {} bdiff {}", basename(&self.asm_vs), score::shape(&self.orig)[1], score::shape(&st.l)[1],
            st.best.0, st.best.1 .0, st.best.1 .1));
        let (mut kept, mut seen, mut n, mut round): (Vec<Directive>, HashSet<Directive>, usize, usize) = (vec![], given.iter().cloned().collect(), 0, 0);
        while st.best.1 .1 != 0 && n < INLINE_CAP && !self.job.out_of_time() {
            round += 1;
            let mut lines = self.inline_trials(&st, &seen)?;
            lines.truncate(INLINE_ROUND.min(INLINE_CAP - n));
            if lines.is_empty() {
                break;
            }
            let short = |d: &Directive| match d { Directive::Inline(x) => format!("{} {}", x.path, if x.yes { "yes" } else { "no" }), d => d.to_string() };
            self.say(format!("#   round {round}, {} trial(s): {}", lines.len(), lines.iter().map(short).collect::<Vec<_>>().join("; ")));
            let numbered: Vec<(usize, &Directive)> = lines.iter().enumerate().collect();
            let got = self.job.map(&numbered, |(k, d)| {
                let ls: Vec<Directive> = given.iter().chain(&kept).chain([*d, &log]).cloned().collect();
                let c = self.job.compile(&format!("inline/r{round}_{k}"), Some(&ls))?;
                let l = job::listing(&c.asm, &self.fname)?;
                Ok(State { best: self.closeness(&l), c, l })
            })?;
            n += lines.len();
            seen.extend(lines.iter().cloned());
            let mut pick: Option<(State, &Directive)> = None;
            for (t, d) in got.into_iter().zip(&lines) {
                self.say(format!("#     {:<70} calls {} apart, rdiff {} bdiff {}", short(d).chars().take(70).collect::<String>(), t.best.0, t.best.1 .0, t.best.1 .1));
                if t.best.0 <= st.best.0 && t.best.1 < pick.as_ref().map_or(st.best.1, |p| p.0.best.1) {
                    pick = Some((t, d));
                }
            }
            let Some((t, d)) = pick else {
                self.say("#   no trial brought the code closer: stopped");
                break;
            };
            self.say(format!("#   kept: {d} (calls {} apart, rdiff {} bdiff {})", t.best.0, t.best.1 .0, t.best.1 .1));
            kept.push(d.clone());
            st = t;
        }
        if n >= INLINE_CAP && st.best.1 != (0, 0) {
            self.say(format!("#   the inline derive's {INLINE_CAP} trial compiles are spent (calls {} apart, rdiff {})", st.best.0, st.best.1 .0));
        }
        let new = !kept.is_empty();
        self.set.inline.extend(kept);
        Ok(new)
    }

    fn inline_trials(&self, st: &State, seen: &HashSet<Directive>) -> R<Vec<Directive>> {
        let sites: Vec<&InlineSite> = st.c.answers.inlinesites.iter().filter(|s| crate::frames::own(&s.func, &self.fname)).collect();
        let (srcl, base) = source_lines(&st.c.asm, &self.fname)?;
        let text = |l: &Listing| -> Vec<String> { l.cs_text().iter().map(|x| format!("{} {}", x.0, x.1)).collect() };
        let at = calls(&text(&st.l), &text(&self.orig), &srcl, false);
        let mut size: HashMap<&str, i64> = HashMap::new();
        for s in &sites {
            size.entry(&s.callee).or_insert_with(|| job::listing(&st.c.asm, &s.callee).map_or(0, |l| l.rows.len() as i64));
        }
        let weighed: Vec<Weighed> = sites.iter().map(|s| {
            let n = size[s.callee.as_str()];
            let fit = at.near.iter().map(|(x, u)| (if n != 0 { (n - u).abs() } else { 999 }, x.map_or(0, |x| (s.line.unwrap_or(0) - (x - base)).abs()))).min().unwrap_or((999, 0));
            Weighed { callee: s.callee.clone(), inlined: s.inlined, refused: s.cost == Some(false), depth: s.depth.unwrap_or(0), seq: s.seq.unwrap_or(0), fit, size: n }
        }).collect();
        let names: Vec<String> = at.mine.iter().filter_map(|i| st.l.rows[*i].1.split_whitespace().last().map(String::from)).collect();
        let g = Gaps { near: !at.near.is_empty(), names, more: !at.more.is_empty(), less: !at.less.is_empty(), net: st.l.rows.len() as i64 - self.orig.rows.len() as i64 };
        let line = |path: InlinePath, yes: bool| -> Directive { InlineLine { func: self.fname.clone(), path, yes }.into() };
        let plain = |callee: &str, yes: bool| line(InlinePath(vec![Web::all(callee)]), yes);
        let mut out: Vec<Directive> = vec![];
        let mut put = |d: Directive| -> bool {
            let new = !seen.contains(&d) && !out.contains(&d) && !self.avoided(&d);
            if new {
                out.push(d);
            }
            new
        };
        // (a callee, the answer) -> how many of its sites have a trial
        let mut per: Vec<((&str, bool), usize)> = vec![];
        for t in votes::inline(&weighed, &g) {
            let s = sites[t.site];
            let d = if t.plain { plain(&s.callee, t.yes) } else { line(s.path.parse()?, t.yes) };
            if put(d) {
                let k = (s.callee.as_str(), t.yes);
                match per.iter_mut().find(|p| p.0 == k) {
                    Some(p) => p.1 += 1,
                    None => per.push((k, 1)),
                }
            }
        }
        for ((callee, yes), _) in per.into_iter().filter(|p| p.1 > 1) {
            put(plain(callee, yes));
        }
        if out.is_empty() {
            self.say(format!("#   no candidate site: {} call(s) only the original makes, {} only ours makes, {} stretch(es) where ours is longer, {} shorter; {} site(s) weighed", at.near.len(),
                at.mine.len(), at.more.len(), at.less.len(), sites.len()));
        }
        Ok(out)
    }

    /// Each two-address candidate where the code differs, with its other source overwritten: kept when (rdiff, bdiff) falls,
    /// register-blind first because the registers are derived afterwards. A copy adds references to its variable, which raises
    /// that one's priority in Color: when that alone moved it, a `prio` line puts it back.
    pub(super) fn dest(&mut self) -> R<()> {
        self.on.retain(|k| *k != Kind::Dest);
        if self.others() > self.set.dest.len() {
            self.say("# dest: not derived: the given lines are named on the compile without another dest line");
        } else if self.job.out_of_time() {
            self.job.skip("the dest derive");
        } else {
            self.started(Kind::Dest);
            if self.dests()? {
                self.rebase_dest()?;
                self.say("# dest: the forced code is the original's: no other kind is derived");
                self.on.clear();
                return Ok(());
            }
        }
        if self.set.dest.is_empty() { Ok(()) } else { self.rebase_dest() }
    }
    /// -> they give the original's code
    fn dests(&mut self) -> R<bool> {
        let trial = |name: String, ls: &[Directive]| -> R<((i64, i64), Compiled)> {
            let c = self.job.compile(&format!("dest/{name}"), Some(&self.set.with_all(ls)))?;
            Ok((self.blind(&job::listing(&c.asm, &self.fname)?), c))
        };
        let line = |k: u32, source: u8| -> Directive { DestLine { func: self.fname.clone(), k, source }.into() };
        let (mut best, c) = trial("list".into(), &[line(DEST_LIST, 1)])?;
        if best.1 == 0 {
            return Ok(false);
        }
        struct Site {
            k: u32,
            line: Directive,
            op: &'static str,
            at: i64,
            /// the source now overwritten
            var: String,
        }
        // where an `op reg, reg` of ours differs from the original's: (mnemonic, source line)
        let l = job::listing(&c.asm, &self.fname)?;
        let (srcl, base) = source_lines(&c.asm, &self.fname)?;
        let (keys, bad) = score::differing(&l, &self.orig);
        let two = regex::Regex::new(r"^(?:e?[abcd]x|e?[sd]i|ebp|[abcd][lh])\s*,\s*(?:e?[abcd]x|e?[sd]i|ebp|[abcd][lh])$").unwrap();
        let here: HashSet<(&str, Option<i64>)> = l.rows.iter().enumerate().filter(|(i, r)| keys.get(*i).copied().flatten().is_some_and(|k| bad.contains(&(k as i64))) && two.is_match(r.1.trim()))
            .map(|(i, r)| (r.0.as_str(), srcl.get(i).copied().flatten().map(|x| x - base))).collect();
        let given: Vec<u32> = self.set.dest.iter().filter_map(|d| match d { Directive::Dest(d) => Some(d.k), _ => None }).collect();
        let all = c.answers.destcand.get(&self.fname).map_or(&[][..], Vec::as_slice);
        let mut sites: Vec<Site> = all.iter().filter_map(|s| {
            let (op, k, to) = (dest_op(s.op)?, s.k? as u32, s.dest?);
            if !here.iter().any(|x| x.0 == op) || given.contains(&k) {
                return None;
            }
            let var = s.src.get((2 - to) as usize)?.trim_start_matches('_').to_string();
            Some(Site { k, line: line(k, (3 - to) as u8), op, at: s.line.unwrap_or(0), var })
        }).collect();
        sites.sort_by_key(|s| !here.contains(&(s.op, Some(s.at))));
        sites.truncate(DEST_CAP);
        self.say(format!("# dest derive against {}: {} two-address candidate(s), {} where the code differs; rdiff {} bdiff {}", basename(&self.asm_vs), all.len(), sites.len(), best.0, best.1));
        let mut st: (Vec<Directive>, Option<Compiled>) = (vec![], None);
        let late = scan(self.job, &sites, &mut st, |st, s| trial(format!("k{}", s.k), &[&st.0[..], std::slice::from_ref(&s.line)].concat()), |st, s, (sc, c)| {
            let number = c.number[st.0.len()];
            let ok = sc < best && c.answers.dest.of(number).iter().any(|e| e.what == What::Applied);
            self.say(format!("#   {} {} line {}: rdiff {} bdiff {}{}", s.line, s.op, s.at, sc.0, sc.1, if ok { ", kept" } else { "" }));
            if ok {
                best = sc;
                st.0.push(s.line.clone());
                st.1 = Some(c);
            }
            Ok(ok)
        })?;
        if late {
            self.job.skip("the rest of the dest derive");
        }
        let (kept, last) = st;
        let mut back: Vec<Directive> = vec![];
        if let (Some(c), true, true) = (&last, best.1 != 0, self.on(Kind::Prio) && self.force.spill.is_some()) {
            let f1 = run::pick(self.job, c, &self.job.func, Some(&self.orig))?;
            for s in sites.iter().filter(|s| kept.contains(&s.line)) {
                let Some(f1) = f1.as_ref().filter(|_| !self.job.out_of_time()) else { break };
                let prio = |f: &crate::job::Regs| -> R<Option<i64>> { Ok(match f.prio_rows(&s.var)?[..] { [k] => f.f.rows[k].prio.get(), _ => None }) };
                let (Some(was), Some(now)) = (prio(&self.base)?, prio(f1)?) else { continue };
                if was == now {
                    continue;
                }
                let d: Directive = PrioLine { func: self.fname.clone(), var: Web::all(&s.var), mode: PrioMode::Value(was) }.into();
                let (sc, _) = trial(format!("prio-{}", back.len()), &[&kept[..], &back, std::slice::from_ref(&d)].concat())?;
                let ok = (sc.1, sc.0) < (best.1, best.0);
                self.say(format!("#   {d} (its priority without the copy; {now} with it): rdiff {} bdiff {}{}", sc.0, sc.1, if ok { ", kept" } else { "" }));
                if ok {
                    back.push(d);
                    best = sc;
                }
            }
        }
        if kept.iter().any(|d| self.avoided(d)) {         // the given file left one out: the others were tried on top of it
            return Ok(false);
        }
        let any = !kept.is_empty();
        self.set.dest.extend(kept);
        back.into_iter().for_each(|d| self.add(d));
        Ok(any && best.1 == 0)
    }

    /// The operand sorts the original's code shows the other way round (tools/opsites.py).
    pub(super) fn swaps(&mut self) {
        #[derive(Deserialize)]
        struct Sorts {
            /// (the sort's number, how it was read)
            swaps: Vec<(u32, String)>,
            counts: Vec<(String, usize)>,
        }
        // a fault of this kind's analysis: the kind fails, the other kinds go on
        let got: Sorts = match self.ask("swaps", "swap", &[], true, false) {
            Ok(s) => s,
            Err(e) => return self.say(format!("# kind swap FAILED (a tool fault, please report): {}; no swap line derived, the other kinds go on", e.text())),
        };
        self.say(format!("# swap directives derived from {} (opsites: the original's operand order per commutative sort; {})", self.asm_vs,
            if got.counts.is_empty() { "no sorts".into() } else { got.counts.iter().map(|(k, n)| format!("{n} {k}")).collect::<Vec<_>>().join(", ") }));
        for (k, note) in got.swaps {
            let d: Directive = SwapLine { func: self.fname.clone(), k }.into();
            let given = self.group(Group::Value).iter().any(|x| matches!(x, Directive::Swap(s) if s.k == k));
            if !given && !self.avoided(&d) {
                self.say(format!("#   {d}   ({note})"));
                self.add(d);
            }
        }
    }
}
